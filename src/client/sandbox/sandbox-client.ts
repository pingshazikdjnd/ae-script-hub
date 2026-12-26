import type { SandboxSnapshot, UIEventPayload, VirtualAssetsInput } from '../../shared/types.ts';
import { bootAeSandboxEngine } from './ae-engine.ts';

interface PendingRequest {
  resolve: (snap: SandboxSnapshot) => void;
  timer: ReturnType<typeof setTimeout>;
}

const EXECUTION_TIMEOUT_MS = 5000;

/**
 * Null-origin `<iframe sandbox="allow-scripts">` host document.
 * - Omitting `allow-same-origin` places execution in an opaque `null` origin
 *   with ZERO access to parent DOM, localStorage, sessionStorage, cookies, or `/api/admin/*`.
 * - Strict CSP (`connect-src 'none'`, `img-src 'none'`) enforces browser-level network egress blocking.
 * - Spawns an inner Blob Web Worker when permitted by the browser (double-layer isolation),
 *   gracefully falling back to in-iframe execution while preserving null-origin + CSP isolation.
 */
function buildSandboxIframeSrcdoc(): string {
  return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline' 'unsafe-eval' blob:; worker-src blob:; connect-src 'none'; img-src 'none'; media-src 'none'; frame-src 'none';"></head><body><script>
(function() {
  var worker = null;
  var fallbackHandler = null;
  var ready = false;

  function sendToParent(data) {
    window.parent.postMessage({ __aeshSandbox: true, payload: data }, '*');
  }

  window.addEventListener('message', function(ev) {
    if (ev.source !== window.parent) return;
    var msg = ev.data;
    if (!msg || !msg.__aeshHost) return;

    if (msg.kind === 'init' && !ready) {
      ready = true;
      var engineSrc = msg.engineSrc;
      var workerBootstrap =
        'var __engine = ' + engineSrc + ';\\n' +
        'try { self.fetch = undefined; self.XMLHttpRequest = undefined; self.WebSocket = undefined; self.importScripts = undefined; } catch(e) {}\\n' +
        '__engine(function(out){ self.postMessage(out); }, function(cb){ self.onmessage = function(e){ cb(e.data); }; }, "iframe-worker-csp");';

      try {
        var blob = new Blob([workerBootstrap], { type: 'text/javascript' });
        var url = URL.createObjectURL(blob);
        worker = new Worker(url);
        worker.onmessage = function(we) { sendToParent(we.data); };
        worker.onerror = function(err) {
          sendToParent({
            requestId: -1,
            snapshot: {
              uiRoot: null, comps: [], activeCompId: null,
              logs: [{ level: 'error', message: err.message || 'Worker error', timestamp: Date.now() }],
              executionMs: 0, isolationMode: 'iframe-worker-csp', error: err.message || 'Worker error'
            }
          });
        };
      } catch (e) {
        // Fallback: run directly inside this null-origin CSP-locked iframe
        var bootFn = new Function('return (' + engineSrc + ')')();
        bootFn(
          function(out) { sendToParent(out); },
          function(cb) { fallbackHandler = cb; },
          'iframe-worker-csp'
        );
      }
      sendToParent({ kind: 'ready' });
      return;
    }

    if (msg.kind === 'exec') {
      if (worker) {
        worker.postMessage(msg.payload);
      } else if (fallbackHandler) {
        fallbackHandler(msg.payload);
      }
    }
  });

  sendToParent({ kind: 'boot' });
})();
</script></body></html>`;
}

export class AeSandboxClient {
  private iframe: HTMLIFrameElement | null = null;
  private readyPromise: Promise<void> | null = null;
  private resolveReady: (() => void) | null = null;
  private reqId = 1;
  private pending = new Map<number, PendingRequest>();
  private messageListener: ((ev: MessageEvent) => void) | null = null;

  private ensureSandbox(): Promise<void> {
    if (this.iframe && this.readyPromise) {
      return this.readyPromise;
    }

    this.readyPromise = new Promise<void>((resolve) => {
      this.resolveReady = resolve;
    });

    const iframe = document.createElement('iframe');
    iframe.setAttribute('sandbox', 'allow-scripts');
    iframe.style.display = 'none';
    iframe.setAttribute('aria-hidden', 'true');
    iframe.srcdoc = buildSandboxIframeSrcdoc();

    const listener = (ev: MessageEvent) => {
      if (!this.iframe || ev.source !== this.iframe.contentWindow) return;
      const msg = ev.data as { __aeshSandbox?: boolean; payload?: Record<string, unknown> } | null;
      if (!msg || !msg.__aeshSandbox || !msg.payload) return;

      const payload = msg.payload;
      if (payload.kind === 'boot') {
        this.iframe.contentWindow?.postMessage(
          {
            __aeshHost: true,
            kind: 'init',
            engineSrc: bootAeSandboxEngine.toString(),
          },
          '*',
        );
        return;
      }

      if (payload.kind === 'ready') {
        this.resolveReady?.();
        this.resolveReady = null;
        return;
      }

      const requestId = Number(payload.requestId);
      const snapshot = payload.snapshot as SandboxSnapshot | undefined;
      if (!snapshot) return;

      const entry = this.pending.get(requestId);
      if (entry) {
        clearTimeout(entry.timer);
        this.pending.delete(requestId);
        entry.resolve(snapshot);
      } else if (requestId === -1) {
        for (const [, p] of this.pending) {
          clearTimeout(p.timer);
          p.resolve(snapshot);
        }
        this.pending.clear();
        this.resetSandbox();
      }
    };

    this.messageListener = listener;
    window.addEventListener('message', listener);
    document.body.appendChild(iframe);
    this.iframe = iframe;

    return this.readyPromise;
  }

  private resetSandbox(): void {
    if (this.messageListener) {
      window.removeEventListener('message', this.messageListener);
      this.messageListener = null;
    }
    if (this.iframe) {
      this.iframe.remove();
      this.iframe = null;
    }
    this.readyPromise = null;
    this.resolveReady = null;
  }

  private async dispatch(
    payload:
      | { kind: 'run'; source: string; virtualAssets?: VirtualAssetsInput }
      | { kind: 'ui_event'; event: UIEventPayload },
  ): Promise<SandboxSnapshot> {
    await this.ensureSandbox();
    const requestId = this.reqId++;

    return new Promise<SandboxSnapshot>((resolve) => {
      const timer = setTimeout(() => {
        this.pending.delete(requestId);
        this.resetSandbox();
        resolve({
          uiRoot: null,
          comps: [],
          activeCompId: null,
          logs: [
            {
              level: 'security',
              message: `双层强隔离沙箱执行超过 ${EXECUTION_TIMEOUT_MS}ms（疑似死循环或重度阻塞），已自动强制销毁隔离容器。`,
              timestamp: Date.now(),
            },
          ],
          executionMs: EXECUTION_TIMEOUT_MS,
          isolationMode: 'iframe-worker-csp',
          error: '执行超时，沙箱已强制终止',
        });
      }, EXECUTION_TIMEOUT_MS);

      this.pending.set(requestId, { resolve, timer });
      this.iframe?.contentWindow?.postMessage(
        {
          __aeshHost: true,
          kind: 'exec',
          payload: { ...payload, requestId },
        },
        '*',
      );
    });
  }

  run(source: string, virtualAssets?: VirtualAssetsInput): Promise<SandboxSnapshot> {
    // Always spin up a fresh null-origin iframe + worker to prevent cross-script state leaks
    this.resetSandbox();
    return this.dispatch({ kind: 'run', source, virtualAssets });
  }

  sendUiEvent(event: UIEventPayload): Promise<SandboxSnapshot> {
    return this.dispatch({ kind: 'ui_event', event });
  }

  dispose(): void {
    for (const [, p] of this.pending) {
      clearTimeout(p.timer);
    }
    this.pending.clear();
    this.resetSandbox();
  }
}
