import type { SandboxSnapshot, UIEventPayload, VirtualAssetsInput } from '../../shared/types.ts';
import { bootAeSandboxEngine } from './ae-engine.ts';

interface PendingRequest {
  resolve: (snap: SandboxSnapshot) => void;
  timer: ReturnType<typeof setTimeout>;
}

const EXECUTION_TIMEOUT_MS = 5000;
const SAFE_DATA_IMAGE_URL_RE = /^data:image\/(png|jpeg|webp|gif);base64,/i;

type ReadyStatus = 'ready' | 'cancelled' | 'timeout';

function makeCancelledSnapshot(): SandboxSnapshot {
  return {
    uiRoot: null,
    comps: [],
    activeCompId: null,
    logs: [],
    executionMs: 0,
    isolationMode: 'iframe-worker-csp',
    cancelled: true,
  };
}

function makeTimeoutSnapshot(message: string, error: string): SandboxSnapshot {
  return {
    uiRoot: null,
    comps: [],
    activeCompId: null,
    logs: [
      {
        level: 'security',
        message,
        timestamp: Date.now(),
      },
    ],
    executionMs: EXECUTION_TIMEOUT_MS,
    isolationMode: 'iframe-worker-csp',
    error,
  };
}

export interface AssetUrlWhitelist {
  imageUrls: ReadonlySet<string>;
  videoUrls: ReadonlySet<string>;
}

function isWhitelistedImageScheme(url: unknown): url is string {
  if (typeof url !== 'string' || !url) return false;
  if (/^data:image\/svg/i.test(url)) return false;
  if (/^(?:https?:|javascript:|\/\/|\.|\/)/i.test(url.trim())) return false;
  return (
    (SAFE_DATA_IMAGE_URL_RE.test(url.trim()) && !/[<>"']/.test(url)) ||
    url.startsWith('blob:')
  );
}

function isWhitelistedVideoScheme(url: unknown): url is string {
  if (typeof url !== 'string' || !url) return false;
  return url.startsWith('blob:') || (/^\/api\/(?:vfx|scripts)\//.test(url) && !url.includes('..'));
}

export function collectVirtualAssetWhitelist(virtualAssets?: VirtualAssetsInput): AssetUrlWhitelist {
  const imageUrls = new Set<string>();
  const videoUrls = new Set<string>();
  if (virtualAssets) {
    if (isWhitelistedImageScheme(virtualAssets.coverDataUrl)) {
      imageUrls.add(virtualAssets.coverDataUrl);
    }
    if (isWhitelistedVideoScheme(virtualAssets.videoUrl)) {
      videoUrls.add(virtualAssets.videoUrl);
    }
    if (virtualAssets.videos) {
      for (const meta of Object.values(virtualAssets.videos)) {
        if (meta && isWhitelistedVideoScheme(meta.url)) {
          videoUrls.add(meta.url);
        }
      }
    }
  }
  return { imageUrls, videoUrls };
}

export function sanitizeSnapshotAssets(
  snapshot: SandboxSnapshot,
  whitelist: AssetUrlWhitelist,
): SandboxSnapshot {
  if (!Array.isArray(snapshot.comps) || snapshot.comps.length === 0) {
    return snapshot;
  }
  return {
    ...snapshot,
    comps: snapshot.comps.map((comp) => ({
      ...comp,
      layers: Array.isArray(comp.layers)
        ? comp.layers.map((layer) => {
            let safeImage: string | undefined = undefined;
            if (typeof layer.imageDataUrl === 'string' && layer.imageDataUrl) {
              if (
                isWhitelistedImageScheme(layer.imageDataUrl) &&
                (SAFE_DATA_IMAGE_URL_RE.test(layer.imageDataUrl.trim()) ||
                  whitelist.imageUrls.has(layer.imageDataUrl))
              ) {
                safeImage = layer.imageDataUrl;
              }
            }
            const safeVideo =
              typeof layer.videoUrl === 'string' && whitelist.videoUrls.has(layer.videoUrl)
                ? layer.videoUrl
                : undefined;
            return {
              ...layer,
              imageDataUrl: safeImage,
              videoUrl: safeVideo,
            };
          })
        : [],
    })),
  };
}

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

    if (msg.kind === 'dispose') {
      if (worker) {
        try { worker.terminate(); } catch (e) {}
        worker = null;
      }
      fallbackHandler = null;
      return;
    }

    if (msg.kind === 'init' && !ready) {
      ready = true;
      var engineSrc = msg.engineSrc;
      var workerBootstrap =
        '(function(){\\n' +
        '  var __postMessage = self.postMessage.bind(self);\\n' +
        '  var __engine = ' + engineSrc + ';\\n' +
        '  try { self.fetch = undefined; self.XMLHttpRequest = undefined; self.WebSocket = undefined; self.importScripts = undefined; self.EventSource = undefined; self.postMessage = undefined; } catch(e) {}\\n' +
        '  __engine(function(out){ __postMessage(out); }, function(cb){ self.onmessage = function(e){ cb(e.data); }; }, "iframe-worker-csp");\\n' +
        '})();';

      try {
        var blob = new Blob([workerBootstrap], { type: 'text/javascript' });
        var url = URL.createObjectURL(blob);
        worker = new Worker(url);
        try { URL.revokeObjectURL(url); } catch (e) {}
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
  private sandboxEpoch = 0;
  private readyPromise: Promise<ReadyStatus> | null = null;
  private resolveReady: ((status: ReadyStatus) => void) | null = null;
  private readyTimer: ReturnType<typeof setTimeout> | null = null;
  private reqId = 1;
  private pending = new Map<number, PendingRequest>();
  private messageListener: ((ev: MessageEvent) => void) | null = null;
  private activeWhitelist: AssetUrlWhitelist = {
    imageUrls: new Set<string>(),
    videoUrls: new Set<string>(),
  };

  private ensureSandbox(expectedEpoch: number): Promise<ReadyStatus> {
    if (this.iframe && this.readyPromise) {
      return this.readyPromise;
    }

    this.readyPromise = new Promise<ReadyStatus>((resolve) => {
      this.resolveReady = resolve;
    });

    const iframe = document.createElement('iframe');
    iframe.setAttribute('sandbox', 'allow-scripts');
    iframe.style.display = 'none';
    iframe.setAttribute('aria-hidden', 'true');
    iframe.srcdoc = buildSandboxIframeSrcdoc();

    this.readyTimer = setTimeout(() => {
      this.readyTimer = null;
      if (expectedEpoch !== this.sandboxEpoch) return;
      if (this.resolveReady) {
        const res = this.resolveReady;
        this.resolveReady = null;
        res('timeout');
      }
      this.resetSandbox();
    }, EXECUTION_TIMEOUT_MS);

    const listener = (ev: MessageEvent) => {
      if (expectedEpoch !== this.sandboxEpoch) return;
      if (!this.iframe || this.iframe !== iframe || ev.source !== iframe.contentWindow) return;
      const msg = ev.data as { __aeshSandbox?: boolean; payload?: Record<string, unknown> } | null;
      if (!msg || !msg.__aeshSandbox || !msg.payload) return;

      const payload = msg.payload;
      if (payload.kind === 'boot') {
        iframe.contentWindow?.postMessage(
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
        if (this.readyTimer) {
          clearTimeout(this.readyTimer);
          this.readyTimer = null;
        }
        this.resolveReady?.('ready');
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
        entry.resolve(sanitizeSnapshotAssets(snapshot, this.activeWhitelist));
      } else if (requestId === -1) {
        const sanitized = sanitizeSnapshotAssets(snapshot, this.activeWhitelist);
        for (const [, p] of this.pending) {
          clearTimeout(p.timer);
          p.resolve(sanitized);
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
    this.sandboxEpoch += 1;
    if (this.readyTimer) {
      clearTimeout(this.readyTimer);
      this.readyTimer = null;
    }
    if (this.pending.size > 0) {
      const cancelled = makeCancelledSnapshot();
      for (const [, p] of this.pending) {
        clearTimeout(p.timer);
        p.resolve(cancelled);
      }
      this.pending.clear();
    }
    if (this.resolveReady) {
      const resolve = this.resolveReady;
      this.resolveReady = null;
      resolve('cancelled');
    }
    this.readyPromise = null;
    if (this.messageListener) {
      window.removeEventListener('message', this.messageListener);
      this.messageListener = null;
    }
    if (this.iframe) {
      try {
        this.iframe.contentWindow?.postMessage({ __aeshHost: true, kind: 'dispose' }, '*');
      } catch {
        // Ignore teardown postMessage failure
      }
      this.iframe.remove();
      this.iframe = null;
    }
  }

  private async dispatch(
    payload:
      | { kind: 'run'; source: string; virtualAssets?: VirtualAssetsInput }
      | { kind: 'ui_event'; event: UIEventPayload },
  ): Promise<SandboxSnapshot> {
    const epoch = this.sandboxEpoch;
    const readyStatus = await this.ensureSandbox(epoch);
    if (readyStatus === 'cancelled' || epoch !== this.sandboxEpoch) {
      return makeCancelledSnapshot();
    }
    if (readyStatus === 'timeout') {
      return makeTimeoutSnapshot(
        `双层强隔离沙箱初始化超过 ${EXECUTION_TIMEOUT_MS}ms，已自动销毁容器并取消执行。`,
        '沙箱初始化超时',
      );
    }

    const iframeWin = this.iframe?.contentWindow;
    if (!iframeWin) {
      return makeCancelledSnapshot();
    }

    const requestId = this.reqId++;

    return new Promise<SandboxSnapshot>((resolve) => {
      const timer = setTimeout(() => {
        this.pending.delete(requestId);
        if (epoch !== this.sandboxEpoch) {
          resolve(makeCancelledSnapshot());
          return;
        }
        this.resetSandbox();
        resolve(
          makeTimeoutSnapshot(
            `双层强隔离沙箱执行超过 ${EXECUTION_TIMEOUT_MS}ms（疑似死循环或重度阻塞），已自动强制销毁隔离容器。`,
            '执行超时，沙箱已强制终止',
          ),
        );
      }, EXECUTION_TIMEOUT_MS);

      this.pending.set(requestId, { resolve, timer });
      iframeWin.postMessage(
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
    this.activeWhitelist = collectVirtualAssetWhitelist(virtualAssets);
    return this.dispatch({ kind: 'run', source, virtualAssets });
  }

  sendUiEvent(event: UIEventPayload): Promise<SandboxSnapshot> {
    return this.dispatch({ kind: 'ui_event', event });
  }

  dispose(): void {
    this.resetSandbox();
  }
}
