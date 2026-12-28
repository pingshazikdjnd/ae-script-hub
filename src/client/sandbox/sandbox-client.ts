import type {
  CompIR,
  ConsoleEntry,
  LayerIR,
  LayerTransformIR,
  SandboxSnapshot,
  ScriptUIControlType,
  ScriptUINode,
  UIEventPayload,
  VirtualAssetsInput,
} from '../../shared/types.ts';
import { bootAeSandboxEngine } from './ae-engine.ts';

interface PendingRequest {
  resolve: (snap: SandboxSnapshot) => void;
  timer: ReturnType<typeof setTimeout>;
}

const EXECUTION_TIMEOUT_MS = 5000;
const SAFE_DATA_IMAGE_URL_RE = /^data:image\/(png|jpeg|webp|gif|bmp|avif);base64,/i;
const MAX_SNAPSHOT_COMPS = 16;
const MAX_COMP_LAYERS = 200;
const MAX_SNAPSHOT_LOGS = 200;
const MAX_UI_TREE_DEPTH = 32;
const MAX_UI_TREE_NODES = 500;

type ReadyStatus =
  | { status: 'ready' }
  | { status: 'cancelled' }
  | { status: 'timeout' }
  | { status: 'error'; snapshot: SandboxSnapshot };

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

function makeSanitizeErrorSnapshot(error: string): SandboxSnapshot {
  return {
    uiRoot: null,
    comps: [],
    activeCompId: null,
    logs: [
      {
        level: 'error',
        message: error,
        timestamp: Date.now(),
      },
    ],
    executionMs: 0,
    isolationMode: 'iframe-worker-csp',
    error,
  };
}

function safeCoerceString(value: unknown, fallback = ''): string {
  if (typeof value === 'string') return value;
  try {
    return String(value);
  } catch {
    return fallback;
  }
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

function hasVideoTraversalSegment(url: string): boolean {
  const pathname = url.split(/[?#]/, 1)[0];
  if (url.includes('\\') || pathname.includes('\\') || /%2e%2e/i.test(pathname)) {
    return true;
  }
  for (const seg of pathname.split('/')) {
    if (seg === '.' || seg === '..') return true;
    try {
      const dec = decodeURIComponent(seg);
      if (dec === '.' || dec === '..' || dec.includes('\\') || dec.includes('/')) {
        return true;
      }
    } catch {
      return true;
    }
  }
  return false;
}

function isWhitelistedVideoScheme(url: unknown): url is string {
  if (typeof url !== 'string' || !url) return false;
  return (
    url.startsWith('blob:') ||
    (/^\/api\/(?:vfx|scripts)\//.test(url) && !hasVideoTraversalSegment(url))
  );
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

const DEFAULT_BG_COLOR: [number, number, number] = [0.06, 0.07, 0.1];

function isRecordObject(val: unknown): val is Record<string, unknown> {
  return Boolean(val && typeof val === 'object' && !Array.isArray(val));
}

function clampFiniteNumber(val: unknown, min: number, max: number, fallback: number): number {
  const n = typeof val === 'number' && Number.isFinite(val) ? val : fallback;
  return Math.max(min, Math.min(max, n));
}

function sanitizeBgColor(val: unknown): [number, number, number] {
  if (
    Array.isArray(val) &&
    val.length === 3 &&
    typeof val[0] === 'number' &&
    Number.isFinite(val[0]) &&
    typeof val[1] === 'number' &&
    Number.isFinite(val[1]) &&
    typeof val[2] === 'number' &&
    Number.isFinite(val[2])
  ) {
    return [val[0], val[1], val[2]];
  }
  return [...DEFAULT_BG_COLOR];
}

function isValidVec2Tuple(val: unknown): boolean {
  return (
    Array.isArray(val) &&
    val.length >= 2 &&
    typeof val[0] === 'number' &&
    Number.isFinite(val[0]) &&
    typeof val[1] === 'number' &&
    Number.isFinite(val[1])
  );
}

function isValidAnimatedNumberProp(prop: unknown): boolean {
  return (
    isRecordObject(prop) &&
    typeof prop.value === 'number' &&
    Number.isFinite(prop.value) &&
    Array.isArray(prop.keyframes) &&
    prop.keyframes.every(
      (kf) =>
        isRecordObject(kf) &&
        typeof kf.time === 'number' &&
        Number.isFinite(kf.time) &&
        typeof kf.value === 'number' &&
        Number.isFinite(kf.value),
    )
  );
}

function isValidAnimatedVec2Prop(prop: unknown): boolean {
  return (
    isRecordObject(prop) &&
    isValidVec2Tuple(prop.value) &&
    Array.isArray(prop.keyframes) &&
    prop.keyframes.every(
      (kf) =>
        isRecordObject(kf) &&
        typeof kf.time === 'number' &&
        Number.isFinite(kf.time) &&
        isValidVec2Tuple(kf.value),
    )
  );
}

function isValidLayerTransform(transform: unknown): transform is LayerTransformIR {
  if (!isRecordObject(transform)) return false;
  return (
    isValidAnimatedVec2Prop(transform.anchorPoint) &&
    isValidAnimatedVec2Prop(transform.position) &&
    isValidAnimatedVec2Prop(transform.scale) &&
    isValidAnimatedNumberProp(transform.rotation) &&
    isValidAnimatedNumberProp(transform.opacity)
  );
}

function sanitizeUiTree(root: ScriptUINode | null | undefined): ScriptUINode | null {
  if (!isRecordObject(root)) return null;
  let nodeCount = 0;

  const cloneBounded = (node: unknown, level: number): ScriptUINode | null => {
    if (!isRecordObject(node)) return null;
    if (level > MAX_UI_TREE_DEPTH || nodeCount >= MAX_UI_TREE_NODES) return null;
    nodeCount++;
    const nextChildren: ScriptUINode[] = [];
    if (Array.isArray(node.children) && level < MAX_UI_TREE_DEPTH) {
      for (const child of node.children) {
        if (nodeCount >= MAX_UI_TREE_NODES) break;
        const cloned = cloneBounded(child, level + 1);
        if (cloned) nextChildren.push(cloned);
      }
    }
    const safeId =
      typeof node.id === 'string' && node.id ? node.id : `ui_${nodeCount}`;
    const safeType: ScriptUIControlType =
      typeof node.type === 'string' && node.type
        ? (node.type as ScriptUIControlType)
        : 'group';
    const safeText =
      node.text === undefined ? undefined : safeCoerceString(node.text);
    const safeTitle =
      node.title === undefined ? undefined : safeCoerceString(node.title);
    const safeItems = Array.isArray(node.items)
      ? node.items.slice(0, 200).map((item) => safeCoerceString(item))
      : undefined;

    return {
      ...(node as unknown as ScriptUINode),
      id: safeId,
      type: safeType,
      text: safeText,
      title: safeTitle,
      items: safeItems,
      visible: typeof node.visible === 'boolean' ? node.visible : true,
      enabled: typeof node.enabled === 'boolean' ? node.enabled : true,
      children: nextChildren,
    };
  };

  return cloneBounded(root, 1);
}

export function sanitizeSnapshotAssets(
  snapshot: SandboxSnapshot,
  whitelist: AssetUrlWhitelist,
): SandboxSnapshot {
  if (!isRecordObject(snapshot)) {
    return {
      uiRoot: null,
      comps: [],
      activeCompId: null,
      logs: [],
      executionMs: 0,
      isolationMode: 'iframe-worker-csp',
    };
  }

  const safeUiRoot = sanitizeUiTree(snapshot.uiRoot);
  const safeLogs: ConsoleEntry[] = Array.isArray(snapshot.logs)
    ? snapshot.logs
        .filter((entry): entry is ConsoleEntry => isRecordObject(entry))
        .slice(-MAX_SNAPSHOT_LOGS)
        .map((entry) => ({
          ...entry,
          level:
            entry.level === 'info' ||
            entry.level === 'warn' ||
            entry.level === 'error' ||
            entry.level === 'security'
              ? entry.level
              : 'info',
          message: safeCoerceString(entry.message ?? ''),
          timestamp:
            typeof entry.timestamp === 'number' && Number.isFinite(entry.timestamp)
              ? entry.timestamp
              : 0,
        }))
    : [];

  const safeComps: CompIR[] = Array.isArray(snapshot.comps)
    ? snapshot.comps
        .filter((comp): comp is CompIR => isRecordObject(comp))
        .slice(0, MAX_SNAPSHOT_COMPS)
        .map((comp) => {
          const safeDuration = clampFiniteNumber(comp.duration, 0.5, 360, 10);
          const safeLayers: LayerIR[] = Array.isArray(comp.layers)
            ? comp.layers
                .filter(
                  (layer): layer is LayerIR =>
                    isRecordObject(layer) && isValidLayerTransform(layer.transform),
                )
                .slice(0, MAX_COMP_LAYERS)
                .map((layer) => {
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
                    id: typeof layer.id === 'string' && layer.id ? layer.id : 'layer',
                    name: typeof layer.name === 'string' ? layer.name : 'Layer',
                    enabled: typeof layer.enabled === 'boolean' ? layer.enabled : true,
                    inPoint:
                      typeof layer.inPoint === 'number' && Number.isFinite(layer.inPoint)
                        ? layer.inPoint
                        : 0,
                    outPoint:
                      typeof layer.outPoint === 'number' && Number.isFinite(layer.outPoint)
                        ? layer.outPoint
                        : safeDuration,
                    imageDataUrl: safeImage,
                    videoUrl: safeVideo,
                  };
                })
            : [];
          return {
            ...comp,
            id: typeof comp.id === 'string' && comp.id ? comp.id : 'comp',
            name: typeof comp.name === 'string' ? comp.name : 'Comp',
            width: Math.round(clampFiniteNumber(comp.width, 160, 3840, 1920)),
            height: Math.round(clampFiniteNumber(comp.height, 90, 2160, 1080)),
            duration: safeDuration,
            frameRate: clampFiniteNumber(comp.frameRate, 12, 60, 30),
            bgColor: sanitizeBgColor(comp.bgColor),
            layers: safeLayers,
          };
        })
    : [];

  let safeError: string | undefined;
  if (snapshot.error !== undefined && snapshot.error !== null) {
    safeError = safeCoerceString(snapshot.error, '沙箱返回了无效错误对象');
  }

  return {
    uiRoot: safeUiRoot,
    comps: safeComps,
    activeCompId: typeof snapshot.activeCompId === 'string' ? snapshot.activeCompId : null,
    logs: safeLogs,
    executionMs:
      typeof snapshot.executionMs === 'number' && Number.isFinite(snapshot.executionMs)
        ? snapshot.executionMs
        : 0,
    isolationMode: 'iframe-worker-csp',
    ...(safeError !== undefined ? { error: safeError } : {}),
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
export function buildSandboxIframeSrcdoc(): string {
  return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline' 'unsafe-eval' blob:; worker-src blob:; connect-src 'none'; img-src 'none'; media-src 'none'; frame-src 'none';"></head><body><script>
(function() {
  var worker = null;
  var workerUrl = null;
  var workerBooted = false;
  var fallbackHandler = null;
  var ready = false;

  function revokeWorkerUrl() {
    if (workerUrl) {
      try { URL.revokeObjectURL(workerUrl); } catch (e) {}
      workerUrl = null;
    }
  }

  function sendToParent(data) {
    window.parent.postMessage({ __aeshSandbox: true, payload: data }, '*');
  }

  window.addEventListener('message', function(ev) {
    if (ev.source !== window.parent) return;
    var msg = ev.data;
    if (!msg || !msg.__aeshHost) return;

    if (msg.kind === 'dispose') {
      revokeWorkerUrl();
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
        '  __postMessage({ __workerBooted: true });\\n' +
        '})();';

      try {
        var blob = new Blob([workerBootstrap], { type: 'text/javascript' });
        workerUrl = URL.createObjectURL(blob);
        worker = new Worker(workerUrl);
        worker.onmessage = function(we) {
          var d = we.data;
          if (d && d.__workerBooted) {
            revokeWorkerUrl();
            if (!workerBooted) {
              workerBooted = true;
              sendToParent({ kind: 'ready' });
            }
            return;
          }
          sendToParent(d);
        };
        worker.onerror = function(err) {
          revokeWorkerUrl();
          sendToParent({
            requestId: -1,
            snapshot: {
              uiRoot: null, comps: [], activeCompId: null,
              logs: [{ level: 'error', message: (err && err.message) || 'Worker error', timestamp: Date.now() }],
              executionMs: 0, isolationMode: 'iframe-worker-csp', error: (err && err.message) || 'Worker error'
            }
          });
        };
      } catch (e) {
        revokeWorkerUrl();
        // Fallback: run directly inside this null-origin CSP-locked iframe
        var bootFn = new Function('return (' + engineSrc + ')')();
        bootFn(
          function(out) { sendToParent(out); },
          function(cb) { fallbackHandler = cb; },
          'iframe-worker-csp'
        );
        sendToParent({ kind: 'ready' });
      }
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
        res({ status: 'timeout' });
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
        this.resolveReady?.({ status: 'ready' });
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
        let sanitized: SandboxSnapshot;
        try {
          sanitized = sanitizeSnapshotAssets(snapshot, this.activeWhitelist);
        } catch {
          sanitized = makeSanitizeErrorSnapshot('沙箱快照解析失败');
        }
        entry.resolve(sanitized);
      } else if (requestId === -1) {
        let sanitized: SandboxSnapshot;
        try {
          sanitized = sanitizeSnapshotAssets(snapshot, this.activeWhitelist);
        } catch {
          sanitized = makeSanitizeErrorSnapshot('沙箱启动快照解析失败');
        }
        if (this.resolveReady) {
          const resolve = this.resolveReady;
          this.resolveReady = null;
          resolve({ status: 'error', snapshot: sanitized });
        }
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
      resolve({ status: 'cancelled' });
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
    const readyResult = await this.ensureSandbox(epoch);
    if (readyResult.status === 'timeout') {
      return makeTimeoutSnapshot(
        `双层强隔离沙箱初始化超过 ${EXECUTION_TIMEOUT_MS}ms，已自动销毁容器并取消执行。`,
        '沙箱初始化超时',
      );
    }
    if (readyResult.status === 'error') {
      return readyResult.snapshot;
    }
    if (readyResult.status === 'cancelled' || epoch !== this.sandboxEpoch) {
      return makeCancelledSnapshot();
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
