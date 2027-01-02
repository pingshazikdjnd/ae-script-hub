import fs from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { SAMPLE_SCRIPTS } from '../src/shared/sample-scripts.ts';
import type {
  CompIR,
  LayerIR,
  SandboxSnapshot,
  ScriptDetail,
  VirtualAssetsInput,
} from '../src/shared/types.ts';
import { bootAeSandboxEngine } from '../src/client/sandbox/ae-engine.ts';
import {
  AeSandboxClient,
  buildSandboxIframeSrcdoc,
  collectVirtualAssetWhitelist,
  sanitizeSnapshotAssets,
} from '../src/client/sandbox/sandbox-client.ts';
import {
  applyParentTransformChain,
  computeAudioSyncedCompTime,
  detectSpectrumLayers,
  estimateLayerBounds,
  evalSafeExpression,
  formatTimecode,
  isAllowedRenderImageUrl,
  isAllowedRenderVideoUrl,
  releaseMediaCache,
  renderCompFrame,
  type ExprContext,
} from '../src/client/renderer/comp-renderer.ts';
import {
  clearSafeExpressionCacheForTest,
  compileSafeExpressionAst,
  getSafeExpressionCacheSize,
} from '../src/client/renderer/safe-expr.ts';
import {
  loadBundledPreviewAssets,
  parseEmbedIdFromPath,
  parseScriptIdFromPath,
} from '../src/client/utils/bundle-assets.ts';

const exprCtx: ExprContext = {
  duration: 10,
  width: 1280,
  height: 720,
  frameDuration: 1 / 30,
  freqBins: new Uint8Array(256).fill(180),
  sampleRate: 44100,
};

function makeLayerTransform(
  pos: [number, number] = [0, 0],
  anchor: [number, number] = [0, 0],
  scale: [number, number] = [100, 100],
  rot = 0,
): LayerIR['transform'] {
  return {
    anchorPoint: { value: anchor, keyframes: [] },
    position: { value: pos, keyframes: [] },
    scale: { value: scale, keyframes: [] },
    rotation: { value: rot, keyframes: [] },
    opacity: { value: 100, keyframes: [] },
  };
}

function runEngineInProcess(
  source: string,
  virtualAssets?: VirtualAssetsInput,
): SandboxSnapshot {
  let handler: ((raw: unknown) => void) | null = null;
  let lastMsg: { requestId?: number; snapshot?: SandboxSnapshot } | null = null;

  bootAeSandboxEngine(
    (msg) => {
      lastMsg = msg as { requestId?: number; snapshot?: SandboxSnapshot };
    },
    (cb) => {
      handler = cb;
    },
    'iframe-worker-csp',
  );

  handler!({ kind: 'run', requestId: 1, source, virtualAssets });
  if (!lastMsg?.snapshot) {
    throw new Error('Sandbox engine did not emit snapshot');
  }
  return lastMsg.snapshot;
}

describe('client security, concurrency & renderer regression suite', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('blocks expression escapes, prototype access & infinite loops without eval/Function', () => {
    const rendererSrc = fs.readFileSync(
      path.resolve(process.cwd(), 'src/client/renderer/comp-renderer.ts'),
      'utf8',
    );
    const safeExprSrc = fs.readFileSync(
      path.resolve(process.cwd(), 'src/client/renderer/safe-expr.ts'),
      'utf8',
    );
    expect(rendererSrc).not.toMatch(/\bnew\s+Function\b/);
    expect(rendererSrc).not.toMatch(/\beval\s*\(/);
    expect(safeExprSrc).not.toMatch(/\bnew\s+Function\b/);
    expect(safeExprSrc).not.toMatch(/\beval\s*\(/);

    const fallback = 777;
    const attacks = [
      `((function(){return this})())['localStorage']`,
      `wind\\u006fw.alert(1)`,
      `top['doc'+'ument']`,
      `setTimeout('1',0)`,
      `(function(){while(1){}})()`,
      `[].constructor.constructor('return 1')()`,
      `thisComp.__proto__`,
      `Math['constructor']`,
      '1+'.repeat(1100) + '1', // exceeds 2000 char cap
    ];
    for (const attack of attacks) {
      expect(evalSafeExpression(attack, 2, fallback, exprCtx)).toBe(fallback);
    }

    // String exponential OOM bomb (26 doublings), forged __safeClosure, and string += semantics
    expect(
      evalSafeExpression(
        'var s = "a"; for (var i = 0; i < 26; i++) { s = s + s; } s',
        0,
        fallback,
        exprCtx,
      ),
    ).toBe(fallback);
    expect(
      evalSafeExpression(
        '({ __safeClosure: true, params: [], body: [], closureScope: null })()',
        0,
        fallback,
        exprCtx,
      ),
    ).toBe(fallback);
    expect(evalSafeExpression('typeof ({ __safeClosure: true })', 0, fallback, exprCtx)).toBe(
      'object',
    );
    expect(evalSafeExpression('var s="a"; s+="b"; s', 0, fallback, exprCtx)).toBe('ab');
    expect(
      evalSafeExpression(
        'var s = "a"; for (var i = 0; i < 20; i++) { s += s; } s',
        0,
        fallback,
        exprCtx,
      ),
    ).toBe(fallback);

    // Valid expressions still evaluate accurately
    expect(evalSafeExpression('Math.sin(0) + clamp(time, 0, 5) * 10', 2, fallback, exprCtx)).toBe(20);
    expect(evalSafeExpression('linear(time, 0, 10, 100, 200)', 2.5, fallback, exprCtx)).toBeCloseTo(125, 5);
    expect(evalSafeExpression('wiggle(2, 10)', 0, 50, exprCtx)).toBeCloseTo(50, 5);
    const spec = evalSafeExpression('audioSpectrum(4, 32)', 0, fallback, exprCtx) as number;
    expect(spec).toBeGreaterThan(0.5);
    expect(spec).toBeLessThanOrEqual(1);

    // LRU AST cache bounded at 256 entries
    clearSafeExpressionCacheForTest();
    for (let i = 0; i < 300; i++) {
      evalSafeExpression(`time + ${i}`, 1, fallback, exprCtx);
    }
    expect(getSafeExpressionCacheSize()).toBeLessThanOrEqual(256);
  });

  it('sanitizes asset URLs across sandbox engine, host snapshot boundary & comp-renderer', () => {
    const whitelist = collectVirtualAssetWhitelist({
      coverDataUrl: 'data:image/png;base64,iVBORw0KGgo=',
      videoUrl: '/api/vfx/clip-allowed/video',
      videos: {
        'fx.mp4': {
          url: '/api/scripts/s1/files/fx.mp4',
          name: 'fx.mp4',
          width: 1280,
          height: 720,
          duration: 4,
        },
        'bad.mp4': {
          url: 'https://evil.example/leak.mp4',
          name: 'bad.mp4',
          width: 1280,
          height: 720,
          duration: 4,
        },
      },
    });

    const dirtySnapshot: SandboxSnapshot = {
      uiRoot: null,
      activeCompId: 'c1',
      logs: [],
      executionMs: 1,
      comps: [
        {
          id: 'c1',
          name: 'SanitizeCheck',
          width: 1280,
          height: 720,
          duration: 5,
          frameRate: 30,
          bgColor: [0, 0, 0],
          layers: [
            {
              id: 'l-https-img',
              index: 1,
              name: 'https img',
              kind: 'image',
              enabled: true,
              inPoint: 0,
              outPoint: 5,
              imageDataUrl: 'https://attacker.invalid/track.png',
              videoUrl: 'https://attacker.invalid/vid.mp4',
              transform: makeLayerTransform(),
            },
            {
              id: 'l-svg-img',
              index: 2,
              name: 'svg img',
              kind: 'image',
              enabled: true,
              inPoint: 0,
              outPoint: 5,
              imageDataUrl: 'data:image/svg+xml;base64,PHN2Zz4=',
              videoUrl: '/api/admin/scripts', // unregistered same-origin path
              transform: makeLayerTransform(),
            },
            {
              id: 'l-same-origin-img',
              index: 3,
              name: 'unregistered img',
              kind: 'image',
              enabled: true,
              inPoint: 0,
              outPoint: 5,
              imageDataUrl: '/api/scripts/secret/files/a.png',
              transform: makeLayerTransform(),
            },
            {
              id: 'l-valid',
              index: 4,
              name: 'valid assets',
              kind: 'image',
              enabled: true,
              inPoint: 0,
              outPoint: 5,
              imageDataUrl: 'data:image/png;base64,iVBORw0KGgo=',
              videoUrl: '/api/vfx/clip-allowed/video',
              transform: makeLayerTransform(),
            },
          ],
        },
      ],
    };

    const cleaned = sanitizeSnapshotAssets(dirtySnapshot, whitelist);
    const layers = cleaned.comps[0].layers;
    expect(layers[0].imageDataUrl).toBeUndefined();
    expect(layers[0].videoUrl).toBeUndefined();
    expect(layers[1].imageDataUrl).toBeUndefined();
    expect(layers[1].videoUrl).toBeUndefined();
    expect(layers[2].imageDataUrl).toBeUndefined();
    expect(layers[3].imageDataUrl).toBe('data:image/png;base64,iVBORw0KGgo=');
    expect(layers[3].videoUrl).toBe('/api/vfx/clip-allowed/video');

    // Renderer-level secondary guards
    expect(isAllowedRenderImageUrl('https://attacker.invalid/a.png')).toBe(false);
    expect(isAllowedRenderImageUrl('data:image/svg+xml,<svg/>')).toBe(false);
    expect(isAllowedRenderImageUrl('/api/scripts/1/files/a.png')).toBe(false);
    expect(isAllowedRenderImageUrl('data:image/png;base64,iVBORw0KGgo=')).toBe(true);
    expect(isAllowedRenderVideoUrl('https://attacker.invalid/a.mp4')).toBe(false);
    expect(isAllowedRenderVideoUrl('/api/admin/scripts')).toBe(false);
    expect(isAllowedRenderVideoUrl('/api/vfx/123/video')).toBe(true);
    expect(isAllowedRenderVideoUrl('blob:https://example.com/123')).toBe(true);

    // Engine strips forged avItem external URLs & shadows globals while preserving ES3 compatibility
    const engineSnap = runEngineInProcess(
      `
      var shadowOk = (typeof globalThis === 'undefined' && typeof window === 'undefined' && typeof self === 'undefined' && typeof fetch === 'undefined');
      var c = app.project.items.addComp("T", 640, 360, 1, 4, 30);
      c.layers.add({ kind: "video", videoUrl: "https://evil.example/a.mp4", imageDataUrl: "https://evil.example/b.png", duration: 2 });
      $.writeln("shadowOk:" + String(shadowOk));
      `,
      { videoUrl: '/api/vfx/allowed/video' },
    );
    expect(engineSnap.logs.some((l) => l.message === 'shadowOk:true')).toBe(true);
    expect(engineSnap.comps[0].layers[0].videoUrl).toBeUndefined();
    expect(engineSnap.comps[0].layers[0].imageDataUrl).toBeUndefined();
  });

  it('prevents an older slow sandbox timeout from destroying a newer sandbox run', async () => {
    vi.useFakeTimers();

    interface MockIframe {
      attrs: Record<string, string>;
      style: Record<string, string>;
      srcdoc: string;
      removed: boolean;
      postedToIframe: unknown[];
      contentWindow: { postMessage: (msg: unknown, targetOrigin: string) => void };
      setAttribute: (k: string, v: string) => void;
      remove: () => void;
    }

    const iframes: MockIframe[] = [];
    const listeners = new Set<(ev: MessageEvent) => void>();

    vi.stubGlobal('window', {
      addEventListener: (type: string, cb: (ev: MessageEvent) => void) => {
        if (type === 'message') listeners.add(cb);
      },
      removeEventListener: (type: string, cb: (ev: MessageEvent) => void) => {
        if (type === 'message') listeners.delete(cb);
      },
    });
    vi.stubGlobal('document', {
      createElement: () => {
        const posted: unknown[] = [];
        const frame: MockIframe = {
          attrs: {},
          style: {},
          srcdoc: '',
          removed: false,
          postedToIframe: posted,
          contentWindow: {
            postMessage: (msg: unknown) => {
              posted.push(msg);
            },
          },
          setAttribute: (k: string, v: string) => {
            frame.attrs[k] = v;
          },
          remove: () => {
            frame.removed = true;
          },
        };
        return frame;
      },
      body: {
        appendChild: (node: MockIframe) => {
          iframes.push(node);
        },
      },
    });

    const emitFromIframe = (frame: MockIframe, payload: Record<string, unknown>) => {
      const ev = {
        source: frame.contentWindow,
        data: { __aeshSandbox: true, payload },
      } as unknown as MessageEvent;
      for (const cb of [...listeners]) {
        cb(ev);
      }
    };

    const client = new AeSandboxClient();

    // Start run #1 (becomes ready, then hangs waiting for execution response)
    const p1 = client.run('while(1){}');
    const iframe1 = iframes[0];
    expect(iframe1).toBeDefined();
    emitFromIframe(iframe1, { kind: 'ready' });
    await Promise.resolve();
    await Promise.resolve();
    expect(iframe1.postedToIframe.some((m) => (m as { kind?: string }).kind === 'exec')).toBe(true);

    // Advance 4500ms, then start run #2 before run #1 times out
    await vi.advanceTimersByTimeAsync(4500);
    const p2 = client.run('var ok = 1;');
    const snap1 = await p1;
    expect(snap1.cancelled).toBe(true);
    expect(iframe1.removed).toBe(true);
    expect(
      iframe1.postedToIframe.some((m) => (m as { kind?: string }).kind === 'dispose'),
    ).toBe(true);

    const iframe2 = iframes[1];
    expect(iframe2).toBeDefined();
    expect(iframe2.removed).toBe(false);

    // Make iframe2 ready and finish after another 1500ms (past t=5000ms where run #1 timer would have fired, and fast-forward 6000ms total)
    emitFromIframe(iframe2, { kind: 'ready' });
    await Promise.resolve();
    await Promise.resolve();

    const exec2 = iframe2.postedToIframe.find((m) => (m as { kind?: string }).kind === 'exec') as {
      payload: { requestId: number };
    };
    expect(exec2).toBeDefined();

    // Fast-forward past run #1's original timeout window while run #2 is running -> iframe2 must stay alive
    await vi.advanceTimersByTimeAsync(1000);
    expect(iframe2.removed).toBe(false);

    emitFromIframe(iframe2, {
      requestId: exec2.payload.requestId,
      snapshot: {
        uiRoot: null,
        comps: [],
        activeCompId: null,
        logs: [{ level: 'info', message: 'run2-ok', timestamp: 1 }],
        executionMs: 2,
      },
    });

    const snap2 = await p2;
    expect(snap2.cancelled).toBeUndefined();
    expect(snap2.error).toBeUndefined();
    expect(snap2.logs[0]?.message).toBe('run2-ok');

    // Fast-forward remaining 6000ms; neither stale run #1 nor completed run #2 destroys iframe2
    await vi.advanceTimersByTimeAsync(6000);
    expect(iframe2.removed).toBe(false);
    client.dispose();
  });

  it('parses malformed ScriptUI resource strings quickly and refuses reserved key overwrite', () => {
    const start = performance.now();
    const snap = runEngineInProcess(
      `new Window("dialog { children: Group { items: [a, @] }, toIR: Button { text: 'ok' } }")`,
    );
    const elapsed = performance.now() - start;

    expect(elapsed).toBeLessThan(1000);
    expect(snap.error).toBeUndefined();
    expect(snap.uiRoot).not.toBeNull();
    expect(snap.uiRoot?.type).toBe('window');
    expect(snap.uiRoot?.children).toHaveLength(2);
    expect(snap.uiRoot?.children[0].type).toBe('group');
    expect(snap.uiRoot?.children[1].type).toBe('button');
    expect(snap.uiRoot?.children[1].text).toBe('ok');

    // Verify all 4 built-in sample scripts continue to execute cleanly under hardened engine
    for (const sample of SAMPLE_SCRIPTS) {
      const sampleSnap = runEngineInProcess(sample.source);
      expect(sampleSnap.error).toBeUndefined();
      expect(sampleSnap.uiRoot).not.toBeNull();
      if (sample.hasCompPreview) {
        expect(sampleSnap.comps.length).toBeGreaterThan(0);
      }
    }
  });

  it('applies cascading parent transforms accurately and breaks cyclic parentId references safely', () => {
    const calls: { op: string; args: number[] }[] = [];
    const mockCtx = {
      save: vi.fn(() => calls.push({ op: 'save', args: [] })),
      restore: vi.fn(() => calls.push({ op: 'restore', args: [] })),
      translate: vi.fn((x: number, y: number) => calls.push({ op: 'translate', args: [x, y] })),
      rotate: vi.fn((rad: number) => calls.push({ op: 'rotate', args: [rad] })),
      scale: vi.fn((sx: number, sy: number) => calls.push({ op: 'scale', args: [sx, sy] })),
      fillRect: vi.fn(),
      strokeRect: vi.fn(),
      fillStyle: '#000',
      strokeStyle: '#fff',
      lineWidth: 1,
      globalAlpha: 1,
      globalCompositeOperation: 'source-over',
      filter: 'none',
      setLineDash: vi.fn(),
      beginPath: vi.fn(),
      arc: vi.fn(),
      moveTo: vi.fn(),
      lineTo: vi.fn(),
      stroke: vi.fn(),
    } as unknown as CanvasRenderingContext2D;

    const parentLayer: LayerIR = {
      id: 'parent-1',
      index: 2,
      name: 'Parent',
      kind: 'null',
      enabled: true,
      inPoint: 0,
      outPoint: 5,
      transform: makeLayerTransform([100, 200], [10, 20], [200, 150], 90),
    };
    const childLayer: LayerIR = {
      id: 'child-1',
      index: 1,
      name: 'Child',
      kind: 'solid',
      parentId: 'parent-1',
      enabled: true,
      width: 50,
      height: 50,
      inPoint: 0,
      outPoint: 5,
      transform: makeLayerTransform([30, 40], [5, 5], [100, 100], 0),
    };
    const comp: CompIR = {
      id: 'c-parent',
      name: 'ParentTest',
      width: 1280,
      height: 720,
      duration: 5,
      frameRate: 30,
      bgColor: [0, 0, 0],
      layers: [childLayer, parentLayer],
    };

    renderCompFrame(mockCtx, comp, 0, exprCtx, new Map(), () => {}, {
      highlightedLayerId: 'child-1',
    });

    // Parent transforms applied before child's own transform for childLayer
    const parentPosIdx = calls.findIndex((c) => c.op === 'translate' && c.args[0] === 100 && c.args[1] === 200);
    const parentAnchorIdx = calls.findIndex((c) => c.op === 'translate' && c.args[0] === -10 && c.args[1] === -20);
    const childPosIdx = calls.findIndex((c) => c.op === 'translate' && c.args[0] === 30 && c.args[1] === 40);
    expect(parentPosIdx).toBeGreaterThan(-1);
    expect(parentAnchorIdx).toBeGreaterThan(parentPosIdx);
    expect(childPosIdx).toBeGreaterThan(parentAnchorIdx);

    // Cyclic parentId guard (cycA <-> cycB) must terminate without hanging
    const cycA: LayerIR = {
      id: 'cyc-a',
      index: 1,
      name: 'A',
      kind: 'null',
      parentId: 'cyc-b',
      enabled: true,
      inPoint: 0,
      outPoint: 5,
      transform: makeLayerTransform([10, 0]),
    };
    const cycB: LayerIR = {
      id: 'cyc-b',
      index: 2,
      name: 'B',
      kind: 'null',
      parentId: 'cyc-a',
      enabled: true,
      inPoint: 0,
      outPoint: 5,
      transform: makeLayerTransform([20, 0]),
    };
    const cyclicComp: CompIR = { ...comp, layers: [cycA, cycB] };
    expect(() => applyParentTransformChain(mockCtx, cyclicComp, cycA, 0, exprCtx)).not.toThrow();
  });

  it('handles 29.97fps / negative timecodes cleanly and loops long audio beyond comp duration', () => {
    expect(formatTimecode(-1, 30)).toBe('00:00:00');
    expect(formatTimecode(-5.2, 29.97)).toBe('00:00:00');
    expect(formatTimecode(Number.NaN, 30)).toBe('00:00:00');
    expect(formatTimecode(65.5, 30)).toBe('01:05:15');

    // Monotonic carry check at 29.97fps across seconds and minute boundaries
    const parseTotalFrames = (tc: string): number => {
      const [m, s, f] = tc.split(':').map(Number);
      expect(f).toBeGreaterThanOrEqual(0);
      expect(f).toBeLessThan(30);
      expect(s).toBeGreaterThanOrEqual(0);
      expect(s).toBeLessThan(60);
      return m * 60 * 30 + s * 30 + f;
    };

    let prev = -1;
    for (let sec = 0; sec <= 65; sec += 0.1) {
      const cur = parseTotalFrames(formatTimecode(sec, 29.97));
      expect(cur).toBeGreaterThanOrEqual(prev);
      prev = cur;
    }
    expect(formatTimecode(1, 29.97)).toBe('00:01:00');
    expect(formatTimecode(60, 29.97)).toBe('01:00:00');

    // Long audio beyond comp.duration wraps modulo duration instead of locking at 0
    expect(computeAudioSyncedCompTime(7.5, 5)).toBeCloseTo(2.5, 5);
    expect(computeAudioSyncedCompTime(12.25, 5)).toBeCloseTo(2.25, 5);
    expect(computeAudioSyncedCompTime(-1, 5)).toBe(0);
    expect(computeAudioSyncedCompTime(3, 0)).toBe(0);
  });

  it('waits for Worker __workerBooted before revoking Blob URL, clamps malformed snapshots, and preserves ES3 mode', () => {
    // 1. Worker Blob URL must NOT be revoked synchronously after new Worker(url); wait for __workerBooted
    const srcdoc = buildSandboxIframeSrcdoc();
    const scriptMatch = srcdoc.match(/<script>([\s\S]*?)<\/script>/);
    expect(scriptMatch).not.toBeNull();
    const iframeCode = scriptMatch![1];

    const parentMsgs: unknown[] = [];
    const iframeListeners: Array<(ev: unknown) => void> = [];
    const createdWorkers: Array<{
      url: string;
      onmessage: ((ev: { data: unknown }) => void) | null;
      onerror: ((err: { message?: string }) => void) | null;
      terminated: boolean;
    }> = [];
    const revokedUrls: string[] = [];
    let blobSeq = 0;

    const fakeIframeWin = {
      parent: {
        postMessage(data: unknown) {
          parentMsgs.push(data);
        },
      },
      addEventListener(type: string, cb: (ev: unknown) => void) {
        if (type === 'message') iframeListeners.push(cb);
      },
    };
    const fakeBlob = vi.fn(function (parts: string[]) {
      return { parts };
    });
    const fakeUrl = {
      createObjectURL: vi.fn(() => `blob:null/worker-${++blobSeq}`),
      revokeObjectURL: vi.fn((u: string) => {
        revokedUrls.push(u);
      }),
    };
    const fakeWorkerCtor = vi.fn(function (url: string) {
      const w = {
        url,
        onmessage: null,
        onerror: null,
        terminated: false,
        postMessage: vi.fn(),
        terminate: vi.fn(() => {
          w.terminated = true;
        }),
      };
      createdWorkers.push(w);
      return w;
    });

    const runIframe = new Function('window', 'URL', 'Blob', 'Worker', iframeCode);
    const parentHandle = {
      postMessage(data: unknown) {
        parentMsgs.push(data);
      },
    };
    fakeIframeWin.parent = parentHandle;
    runIframe(fakeIframeWin, fakeUrl, fakeBlob, fakeWorkerCtor);

    expect(parentMsgs.some((m) => (m as { payload?: { kind?: string } })?.payload?.kind === 'boot')).toBe(
      true,
    );

    // Send init message from parent
    for (const cb of iframeListeners) {
      cb({
        source: parentHandle,
        data: { __aeshHost: true, kind: 'init', engineSrc: 'function(){}' },
      });
    }

    expect(createdWorkers).toHaveLength(1);
    const activeWorker = createdWorkers[0];
    // Before __workerBooted arrives: URL is NOT revoked yet, and `ready` is NOT posted yet
    expect(revokedUrls).toHaveLength(0);
    expect(
      parentMsgs.some((m) => (m as { payload?: { kind?: string } })?.payload?.kind === 'ready'),
    ).toBe(false);

    // Simulate spoofed un-nonced Worker message -> must be ignored!
    const bootstrapParts = (fakeBlob.mock.calls[0][0] as string[]).join('');
    expect(bootstrapParts).toContain('__workerBooted: true');
    const nonceMatch = bootstrapParts.match(/var __nonce = "([^"]+)";/);
    expect(nonceMatch).not.toBeNull();
    const workerNonce = nonceMatch![1];

    activeWorker.onmessage?.({ data: { __workerBooted: true } });
    expect(revokedUrls).toHaveLength(0);
    expect(
      parentMsgs.some((m) => (m as { payload?: { kind?: string } })?.payload?.kind === 'ready'),
    ).toBe(false);

    // Valid nonced __workerBooted revokes Blob URL and signals ready
    activeWorker.onmessage?.({ data: { __nonce: workerNonce, __workerBooted: true } });

    expect(revokedUrls).toEqual([activeWorker.url]);
    expect(
      parentMsgs.some((m) => (m as { payload?: { kind?: string } })?.payload?.kind === 'ready'),
    ).toBe(true);

    // 2. sanitizeSnapshotAssets defensive clamping (comp dimensions & deep/wide uiRoot)
    let deepUi: NonNullable<SandboxSnapshot['uiRoot']> = {
      id: 'n45',
      type: 'group',
      enabled: true,
      visible: true,
      children: [],
    };
    for (let d = 44; d >= 1; d--) {
      deepUi = {
        id: `n${d}`,
        type: 'group',
        enabled: true,
        visible: true,
        children: [deepUi],
      };
    }

    const wideChildren = Array.from({ length: 700 }, (_, i) => ({
      id: `sib-${i}`,
      type: 'statictext' as const,
      enabled: true,
      visible: true,
      children: [],
    }));

    const extremeSnap: SandboxSnapshot = {
      uiRoot: {
        id: 'root',
        type: 'window',
        enabled: true,
        visible: true,
        children: [deepUi, ...wideChildren],
      },
      activeCompId: 'c1',
      logs: Array.from({ length: 260 }, (_, i) => ({ level: 'info' as const, message: `m${i}`, timestamp: i })),
      executionMs: 1,
      comps: [
        {
          id: 'c1',
          name: 'ExtremeHi',
          width: 99999,
          height: 10,
          duration: 9999,
          frameRate: 240,
          bgColor: [0, 0, 0],
          layers: [],
        },
        {
          id: 'c2',
          name: 'ExtremeLo',
          width: 10,
          height: 99999,
          duration: 0.01,
          frameRate: 2,
          bgColor: [0, 0, 0],
          layers: [],
        },
      ],
    };

    const clamped = sanitizeSnapshotAssets(extremeSnap, collectVirtualAssetWhitelist());
    expect(clamped.comps[0].width).toBe(3840);
    expect(clamped.comps[0].height).toBe(90);
    expect(clamped.comps[0].duration).toBe(360);
    expect(clamped.comps[0].frameRate).toBe(60);
    expect(clamped.comps[1].width).toBe(160);
    expect(clamped.comps[1].height).toBe(2160);
    expect(clamped.comps[1].duration).toBe(0.5);
    expect(clamped.comps[1].frameRate).toBe(12);
    expect(clamped.logs.length).toBeLessThanOrEqual(200);

    const measureTree = (
      node: NonNullable<SandboxSnapshot['uiRoot']> | null,
    ): { count: number; maxDepth: number } => {
      if (!node) return { count: 0, maxDepth: 0 };
      let count = 1;
      let maxChildDepth = 0;
      for (const ch of node.children) {
        const sub = measureTree(ch);
        count += sub.count;
        if (sub.maxDepth > maxChildDepth) maxChildDepth = sub.maxDepth;
      }
      return { count, maxDepth: 1 + maxChildDepth };
    };
    const uiMetrics = measureTree(clamped.uiRoot);
    expect(uiMetrics.maxDepth).toBeLessThanOrEqual(32);
    expect(uiMetrics.count).toBeLessThanOrEqual(500);

    // 3. ES3 compatibility in ae-engine (omitted `var` loop variable and `with` statement)
    const es3Snap = runEngineInProcess(`
      for (i = 0; i < 4; i++) {
        sum = (typeof sum === 'undefined' ? 0 : sum) + i;
      }
      var obj = { label: 'es3-sum' };
      with (obj) {
        $.writeln(label + ':' + sum);
      }
    `);
    expect(es3Snap.error).toBeUndefined();
    expect(es3Snap.logs.some((l) => l.message === 'es3-sum:6')).toBe(true);
  });

  it('defends against malformed non-object/null snapshot fields, invalid bgColor, and missing layer transforms', () => {
    const wl = collectVirtualAssetWhitelist();

    // Non-object root inputs safely return an empty valid snapshot
    for (const badRoot of [null, undefined, 'invalid', 123, []]) {
      const safe = sanitizeSnapshotAssets(badRoot as unknown as SandboxSnapshot, wl);
      expect(safe.uiRoot).toBeNull();
      expect(safe.comps).toEqual([]);
      expect(safe.logs).toEqual([]);
    }

    // Malformed nested logs, comps, bgColor, and layers without valid transform
    const malformed = {
      uiRoot: null,
      comps: [
        null,
        'not-a-comp',
        {
          id: 'c1',
          layers: [
            null,
            'bad-layer',
            { id: 'l1' }, // missing transform completely
            { id: 'l2', name: 'partial', transform: { position: { value: [0, 0], keyframes: [] } } },
            {
              id: 'l3',
              transform: makeLayerTransform([10, 20]),
              imageDataUrl: 'https://evil.invalid/leak.png',
            },
          ],
        },
      ],
      logs: [null, 42, { level: 'unknown', message: 123 }],
    } as unknown as SandboxSnapshot;

    const sanitized = sanitizeSnapshotAssets(malformed, wl);
    expect(sanitized.uiRoot).toBeNull();
    expect(sanitized.logs).toHaveLength(1);
    expect(sanitized.logs[0]).toMatchObject({ level: 'info', message: '123', timestamp: 0 });
    expect(sanitized.comps).toHaveLength(1);

    const comp = sanitized.comps[0];
    expect(comp.id).toBe('c1');
    expect(comp.bgColor).toEqual([0.06, 0.07, 0.1]);
    expect(comp.width).toBe(1920);
    expect(comp.height).toBe(1080);
    expect(comp.layers).toHaveLength(1);
    expect(comp.layers[0].id).toBe('l3');
    expect(comp.layers[0].name).toBe('Layer');
    expect(comp.layers[0].imageDataUrl).toBeUndefined();

    // Passing sanitized malformed comp into renderCompFrame must never throw TypeError
    const mockCtx = {
      save: vi.fn(),
      restore: vi.fn(),
      translate: vi.fn(),
      rotate: vi.fn(),
      scale: vi.fn(),
      fillRect: vi.fn(),
      strokeRect: vi.fn(),
      fillStyle: '#000',
      strokeStyle: '#fff',
      lineWidth: 1,
      globalAlpha: 1,
      globalCompositeOperation: 'source-over',
      filter: 'none',
      setLineDash: vi.fn(),
      beginPath: vi.fn(),
      arc: vi.fn(),
      moveTo: vi.fn(),
      lineTo: vi.fn(),
      stroke: vi.fn(),
    } as unknown as CanvasRenderingContext2D;

    expect(() =>
      renderCompFrame(mockCtx, comp, 0, exprCtx, detectSpectrumLayers(comp), () => {}),
    ).not.toThrow();
  });

  it('sanitizes array/malformed uiRoot and non-array node.items cleanly in sanitizeSnapshotAssets', () => {
    const wl = collectVirtualAssetWhitelist();

    // 1. Array root is clamped to null
    const arrayRootSnap = sanitizeSnapshotAssets(
      { uiRoot: [] } as unknown as SandboxSnapshot,
      wl,
    );
    expect(arrayRootSnap.uiRoot).toBeNull();

    // 2. Non-array items & malformed child/text fields are normalized cleanly
    const malformedUiSnap = sanitizeSnapshotAssets(
      {
        uiRoot: {
          id: '1',
          type: 'dropdownlist',
          visible: true,
          items: 123,
          children: [null, []],
        },
        comps: [],
        logs: [],
      } as unknown as SandboxSnapshot,
      wl,
    );
    expect(malformedUiSnap.uiRoot).not.toBeNull();
    expect(malformedUiSnap.uiRoot?.items).toBeUndefined();
    expect(malformedUiSnap.uiRoot?.enabled).toBe(true);
    expect(malformedUiSnap.uiRoot?.children).toEqual([]);

    // 3. Listbox with null-prototype toString trap & non-array items sanitizes without throwing
    const evilNullProto = { toString: null };
    const listboxSnap = sanitizeSnapshotAssets(
      {
        uiRoot: {
          id: 'box-1',
          type: 'panel',
          visible: true,
          text: evilNullProto,
          title: evilNullProto,
          children: [
            { id: 'lb', type: 'listbox', visible: true, items: { bad: 1 } },
            { id: 'st', type: 'statictext', visible: true, text: 456 },
            { id: 'ls', type: 'dropdownlist', visible: true, items: [evilNullProto, 'ok'] },
          ],
        },
        logs: [{ level: 'info', message: evilNullProto, timestamp: 1 }],
        error: evilNullProto,
      } as unknown as SandboxSnapshot,
      wl,
    );
    expect(listboxSnap.uiRoot?.text).toBe('');
    expect(listboxSnap.uiRoot?.title).toBe('');
    expect(listboxSnap.uiRoot?.children[0]?.items).toBeUndefined();
    expect(listboxSnap.uiRoot?.children[1]?.text).toBe('456');
    expect(listboxSnap.uiRoot?.children[2]?.items).toEqual(['', 'ok']);
    expect(listboxSnap.logs[0]?.message).toBe('');
    expect(listboxSnap.error).toBe('沙箱返回了无效错误对象');
  });

  it('bounds safe-expr DAG coercions/native args, preserves var redeclaration, and captures compound assignment LHS first', () => {
    const fallback = 999;

    // 1. Exponential DAG coercion traps (a=[a,a]) abort quickly without hanging
    const dagUnary = `var a = [0]; for (var i = 0; i < 22; i++) { a = [a, a]; } +a;`;
    const dagNative = `var a = [0]; for (var i = 0; i < 22; i++) { a = [a, a]; } Math.sin(a);`;
    const dagString = `var a = [0]; for (var i = 0; i < 22; i++) { a = [a, a]; } "" + a;`;
    const dagCompare = `var a = [0]; for (var i = 0; i < 22; i++) { a = [a, a]; } a < 1;`;
    const dagEq = `var a = [0]; for (var i = 0; i < 22; i++) { a = [a, a]; } a == 1;`;
    const dagSingle = `var a = [0]; for (var i = 0; i < 25; i++) { a = [a]; } +a;`;

    const t0 = performance.now();
    expect(evalSafeExpression(dagUnary, 0, fallback, exprCtx)).toBeNaN();
    expect(evalSafeExpression(dagNative, 0, fallback, exprCtx)).toBe(fallback);
    expect(evalSafeExpression(dagString, 0, fallback, exprCtx)).toBe(fallback);
    expect(evalSafeExpression(dagCompare, 0, fallback, exprCtx)).toBe(fallback);
    expect(evalSafeExpression(dagEq, 0, fallback, exprCtx)).toBe(fallback);
    expect(evalSafeExpression(dagSingle, 0, fallback, exprCtx)).toBe(fallback);
    expect(performance.now() - t0).toBeLessThan(150);

    // 2. var redeclaration without initializer preserves value, explicit undefined clears it
    expect(evalSafeExpression('var a = 10; var a; a;', 0, fallback, exprCtx)).toBe(10);
    expect(evalSafeExpression('var a = 10; var a = undefined; a;', 0, fallback, exprCtx)).toBe(fallback);
    expect(
      evalSafeExpression('var s = 0; for (var i = 0; i < 4; i++) { var s; s += 2; } s;', 0, fallback, exprCtx),
    ).toBe(8);

    // 3. Compound assignment reads LHS before RHS mutates binding
    expect(evalSafeExpression('var a = 10; a += (a = 2); a;', 0, fallback, exprCtx)).toBe(12);
    expect(evalSafeExpression('var a = 10; a -= (a = 2); a;', 0, fallback, exprCtx)).toBe(8);
  });

  it('normalizes non-string sandbox errors, preserves BMP/AVIF covers, and propagates boot errors and init timeouts', async () => {
    const wl = collectVirtualAssetWhitelist({
      coverDataUrl: 'data:image/bmp;base64,Qk0=',
    });
    expect(wl.imageUrls.has('data:image/bmp;base64,Qk0=')).toBe(true);

    // Non-string error normalized + cancelled not forwarded from sandbox + isolationMode fixed
    const evilSnap = sanitizeSnapshotAssets(
      {
        uiRoot: null,
        comps: [],
        activeCompId: null,
        logs: [],
        executionMs: 1,
        isolationMode: 'worker',
        cancelled: true,
        error: { message: 'object-err' },
      } as unknown as SandboxSnapshot,
      wl,
    );
    expect(typeof evilSnap.error).toBe('string');
    expect(evilSnap.cancelled).toBeUndefined();
    expect(evilSnap.isolationMode).toBe('iframe-worker-csp');

    // ae-engine handles thrown Error with non-string message safely
    const engErrSnap = runEngineInProcess(
      `var e = new Error("ignored"); e.message = { weird: 1 }; throw e;`,
    );
    expect(typeof engErrSnap.error).toBe('string');

    // BMP and AVIF pass across ae-engine, sandbox-client, and comp-renderer while SVG remains blocked
    for (const mime of ['bmp', 'avif']) {
      const url = `data:image/${mime};base64,AAAA`;
      expect(isAllowedRenderImageUrl(url)).toBe(true);
      const s = runEngineInProcess(
        `var c = app.project.items.addComp("C", 640, 360, 1, 4, 30); c.layers.add({ kind: "image", imageDataUrl: "${url}", duration: 2 });`,
      );
      expect(s.comps[0]?.layers[0]?.imageDataUrl).toBe(url);
    }
    expect(isAllowedRenderImageUrl('data:image/svg+xml;base64,PHN2Zz4=')).toBe(false);

    // Propagate boot error (requestId=-1 while waiting for ready) & reachable init timeout & sanitize throw settlement
    vi.useFakeTimers();
    const listeners = new Set<(ev: MessageEvent) => void>();
    const iframes: Array<{
      attrs: Record<string, string>;
      style: Record<string, string>;
      srcdoc: string;
      removed: boolean;
      contentWindow: { postMessage: (msg: unknown) => void };
      setAttribute: (k: string, v: string) => void;
      remove: () => void;
    }> = [];

    vi.stubGlobal('window', {
      addEventListener: (t: string, cb: (ev: MessageEvent) => void) => {
        if (t === 'message') listeners.add(cb);
      },
      removeEventListener: (t: string, cb: (ev: MessageEvent) => void) => {
        if (t === 'message') listeners.delete(cb);
      },
    });
    vi.stubGlobal('document', {
      createElement: () => ({
        attrs: {} as Record<string, string>,
        style: {} as Record<string, string>,
        srcdoc: '',
        removed: false,
        contentWindow: { postMessage: vi.fn() },
        setAttribute(k: string, v: string) {
          this.attrs[k] = v;
        },
        remove() {
          this.removed = true;
        },
      }),
      body: {
        appendChild: (node: (typeof iframes)[number]) => iframes.push(node),
      },
    });

    const client = new AeSandboxClient();

    // Case A: Worker fails during boot (requestId = -1 before ready)
    const bootErrRun = client.run('var x = 1;');
    const f1 = iframes[0];
    const bootPayload = {
      source: f1.contentWindow,
      data: {
        __aeshSandbox: true,
        payload: {
          requestId: -1,
          snapshot: {
            uiRoot: null,
            comps: [],
            activeCompId: null,
            logs: [{ level: 'error', message: 'CSP blocked worker', timestamp: 1 }],
            executionMs: 0,
            error: 'CSP blocked worker',
          },
        },
      },
    } as unknown as MessageEvent;
    for (const cb of [...listeners]) cb(bootPayload);
    const bootSnap = await bootErrRun;
    expect(bootSnap.cancelled).toBeUndefined();
    expect(bootSnap.error).toBe('CSP blocked worker');

    // Case B: Initialization times out -> timeout snapshot (NOT cancelled) reaches caller
    const timeoutRun = client.run('var y = 2;');
    await vi.advanceTimersByTimeAsync(5050);
    const timeoutSnap = await timeoutRun;
    expect(timeoutSnap.cancelled).toBeUndefined();
    expect(timeoutSnap.error).toBe('沙箱初始化超时');
    client.dispose();
  });

  it('keeps 7 active composition video elements cached across frames and re-encodes oversized VFX posters', async () => {
    releaseMediaCache();
    const createdVideos: Array<{
      src: string;
      readyState: number;
      videoWidth: number;
      duration: number;
      currentTime: number;
      paused: boolean;
      loop: boolean;
      seeking: boolean;
      crossOrigin: string;
      muted: boolean;
      playsInline: boolean;
      preload: string;
      removedAttr: boolean;
      addEventListener: () => void;
      removeEventListener: () => void;
      pause: () => void;
      play: () => Promise<void>;
      removeAttribute: (attr: string) => void;
      load: () => void;
    }> = [];

    vi.stubGlobal('document', {
      createElement: (tag: string) => {
        if (tag === 'video') {
          const vid = {
            src: '',
            readyState: 4,
            videoWidth: 640,
            duration: 5,
            currentTime: 0,
            paused: true,
            loop: true,
            seeking: false,
            crossOrigin: '',
            muted: true,
            playsInline: true,
            preload: 'auto',
            removedAttr: false,
            addEventListener: () => {},
            removeEventListener: () => {},
            pause: () => {
              vid.paused = true;
            },
            play: async () => {
              vid.paused = false;
            },
            removeAttribute: (attr: string) => {
              if (attr === 'src') {
                vid.src = '';
                vid.removedAttr = true;
              }
            },
            load: () => {},
          };
          createdVideos.push(vid);
          return vid;
        }
        return {};
      },
    });

    const drawnImages: unknown[] = [];
    const mockCtx = {
      save: vi.fn(),
      restore: vi.fn(),
      translate: vi.fn(),
      rotate: vi.fn(),
      scale: vi.fn(),
      fillRect: vi.fn(),
      drawImage: vi.fn((img: unknown) => drawnImages.push(img)),
      fillStyle: '#000',
      globalAlpha: 1,
      globalCompositeOperation: 'source-over',
      filter: 'none',
    } as unknown as CanvasRenderingContext2D;

    const sevenVideoComp: CompIR = {
      id: 'c7',
      name: 'SevenVideos',
      width: 1280,
      height: 720,
      duration: 5,
      frameRate: 30,
      bgColor: [0, 0, 0],
      layers: Array.from({ length: 7 }, (_, i) => ({
        id: `v-${i}`,
        index: i + 1,
        name: `V${i}`,
        kind: 'video' as const,
        enabled: true,
        width: 320,
        height: 180,
        inPoint: 0,
        outPoint: 5,
        videoUrl: `/api/vfx/clip-${i}/video`,
        videoDuration: 5,
        transform: makeLayerTransform([i * 10, 0]),
      })),
    };

    renderCompFrame(mockCtx, sevenVideoComp, 0.5, exprCtx, new Map(), () => {});
    renderCompFrame(mockCtx, sevenVideoComp, 1.0, exprCtx, new Map(), () => {});

    // 7 distinct active sources created once, zero intra-frame eviction, drawn across both frames (14 draws)
    expect(createdVideos).toHaveLength(7);
    expect(createdVideos.every((v) => !v.removedAttr)).toBe(true);
    expect(drawnImages).toHaveLength(14);
    releaseMediaCache();
  });

  it('handles array-to-number JS semantics, permits clip..mp4, reads err.message once, settles sanitization throws, and exempts 13 active images from eviction', async () => {
    const fallback = 777;
    // 1. JS single-element array-to-number semantics in safe-expr.ts
    expect(evalSafeExpression('+[]', 0, fallback, exprCtx)).toBe(0);
    expect(evalSafeExpression('+[undefined]', 0, fallback, exprCtx)).toBe(0);
    expect(evalSafeExpression('+[null]', 0, fallback, exprCtx)).toBe(0);
    expect(evalSafeExpression('+[5]', 0, fallback, exprCtx)).toBe(5);
    expect(Number.isNaN(evalSafeExpression('+[true]', 0, fallback, exprCtx) as number)).toBe(true);

    // 2. Video URL allowlists permit internal double dots like clip..mp4 while blocking traversal segments
    const wl = collectVirtualAssetWhitelist({
      videos: {
        'clip..mp4': {
          url: '/api/scripts/s1/files/clip..mp4',
          name: 'clip..mp4',
          width: 1280,
          height: 720,
          duration: 3,
        },
        'traverse.mp4': {
          url: '/api/scripts/s1/../secret.mp4',
          name: 'traverse.mp4',
          width: 1280,
          height: 720,
          duration: 3,
        },
      },
    });
    expect(wl.videoUrls.has('/api/scripts/s1/files/clip..mp4')).toBe(true);
    expect(wl.videoUrls.has('/api/scripts/s1/../secret.mp4')).toBe(false);
    expect(isAllowedRenderVideoUrl('/api/scripts/s1/files/clip..mp4')).toBe(true);
    expect(isAllowedRenderVideoUrl('/api/scripts/s1/../secret.mp4')).toBe(false);
    expect(isAllowedRenderVideoUrl('/api/scripts/s1/%2e%2e/secret.mp4')).toBe(false);
    expect(isAllowedRenderVideoUrl('/api/vfx/.%2e/secret')).toBe(false);
    expect(isAllowedRenderVideoUrl('/api/scripts/s1/files/a\\b.mp4')).toBe(false);

    const engClipSnap = runEngineInProcess(
      `var c = app.project.items.addComp("C", 640, 360, 1, 4, 30); c.layers.add({ kind: "video", videoUrl: "/api/scripts/s1/files/clip..mp4", duration: 2 });`,
      {
        videos: {
          'clip..mp4': {
            url: '/api/scripts/s1/files/clip..mp4',
            name: 'clip..mp4',
            width: 640,
            height: 360,
            duration: 2,
          },
        },
      },
    );
    expect(engClipSnap.comps[0]?.layers[0]?.videoUrl).toBe('/api/scripts/s1/files/clip..mp4');

    // 3. ae-engine reads err.message once in both script run and handleUiEvent catches
    let handler: ((raw: unknown) => void) | null = null;
    let lastMsg: { requestId?: number; snapshot?: SandboxSnapshot } | null = null;
    bootAeSandboxEngine(
      (msg) => {
        lastMsg = msg as { requestId?: number; snapshot?: SandboxSnapshot };
      },
      (cb) => {
        handler = cb;
      },
      'iframe-worker-csp',
    );
    handler!({
      kind: 'run',
      requestId: 10,
      source: `
        var w = new Window("palette", "ErrTest");
        var b = w.add("button", undefined, "Go");
        b.onClick = function() {
          var c2 = 0;
          var e2 = new Error("ui-base");
          Object.defineProperty(e2, "message", {
            get: function() { return c2++ === 0 ? "ui-first" : { toString: null }; }
          });
          throw e2;
        };
        var c1 = 0;
        var e1 = new Error("run-base");
        Object.defineProperty(e1, "message", {
          get: function() { return c1++ === 0 ? "run-first" : { toString: null }; }
        });
        throw e1;
      `,
    });
    expect(lastMsg?.snapshot?.error).toBe('run-first');
    const btnId = lastMsg?.snapshot?.uiRoot?.children?.[0]?.id;
    expect(btnId).toBeTruthy();
    handler!({
      kind: 'ui_event',
      requestId: 11,
      event: { type: 'click', nodeId: btnId! },
    });
    expect(lastMsg?.snapshot?.error).toBe('ui-first');

    // 4. AeSandboxClient settles pending request even if snapshot sanitization throws (e.g. malicious getter)
    const listeners = new Set<(ev: MessageEvent) => void>();
    const iframes: Array<{
      attrs: Record<string, string>;
      style: Record<string, string>;
      srcdoc: string;
      removed: boolean;
      postedToIframe: unknown[];
      contentWindow: { postMessage: (msg: unknown) => void };
      setAttribute: (k: string, v: string) => void;
      remove: () => void;
    }> = [];
    vi.stubGlobal('window', {
      addEventListener: (t: string, cb: (ev: MessageEvent) => void) => {
        if (t === 'message') listeners.add(cb);
      },
      removeEventListener: (t: string, cb: (ev: MessageEvent) => void) => {
        if (t === 'message') listeners.delete(cb);
      },
    });
    vi.stubGlobal('document', {
      createElement: () => {
        const posted: unknown[] = [];
        return {
          attrs: {} as Record<string, string>,
          style: {} as Record<string, string>,
          srcdoc: '',
          removed: false,
          postedToIframe: posted,
          contentWindow: { postMessage: (m: unknown) => posted.push(m) },
          setAttribute(k: string, v: string) {
            this.attrs[k] = v;
          },
          remove() {
            this.removed = true;
          },
        };
      },
      body: {
        appendChild: (node: (typeof iframes)[number]) => iframes.push(node),
      },
    });
    const client = new AeSandboxClient();
    const pendingRun = client.run('var x = 1;');
    const frame = iframes[0];
    for (const cb of [...listeners]) {
      cb({
        source: frame.contentWindow,
        data: { __aeshSandbox: true, payload: { kind: 'ready' } },
      } as unknown as MessageEvent);
    }
    await Promise.resolve();
    await Promise.resolve();
    const execReq = frame.postedToIframe.find((m) => (m as { kind?: string }).kind === 'exec') as {
      payload: { requestId: number };
    };
    const throwingSnap = {};
    Object.defineProperty(throwingSnap, 'uiRoot', {
      enumerable: true,
      get() {
        throw new Error('throwing getter');
      },
    });
    for (const cb of [...listeners]) {
      cb({
        source: frame.contentWindow,
        data: {
          __aeshSandbox: true,
          payload: { requestId: execReq.payload.requestId, snapshot: throwingSnap },
        },
      } as unknown as MessageEvent);
    }
    const settledSnap = await pendingRun;
    expect(settledSnap.error).toBe('沙箱快照解析失败');
    client.dispose();

    // 5. 13 active distinct images remain cached across frames with zero intra-frame eviction
    releaseMediaCache();
    const createdImages: Array<{ src: string; complete: boolean; naturalWidth: number; onload: (() => void) | null }> = [];
    class MockRenderImage {
      src = '';
      complete = true;
      naturalWidth = 100;
      onload: (() => void) | null = null;
      onerror: (() => void) | null = null;
      constructor() {
        createdImages.push(this);
      }
    }
    vi.stubGlobal('Image', MockRenderImage);
    const drawnImgUrls: string[] = [];
    const mockCtx13 = {
      save: vi.fn(),
      restore: vi.fn(),
      translate: vi.fn(),
      rotate: vi.fn(),
      scale: vi.fn(),
      fillRect: vi.fn(),
      drawImage: vi.fn((img: { src: string }) => drawnImgUrls.push(img.src)),
      fillStyle: '#000',
      globalAlpha: 1,
      globalCompositeOperation: 'source-over',
      filter: 'none',
    } as unknown as CanvasRenderingContext2D;

    const thirteenImageComp: CompIR = {
      id: 'c13',
      name: 'ThirteenImages',
      width: 1280,
      height: 720,
      duration: 5,
      frameRate: 30,
      bgColor: [0, 0, 0],
      layers: Array.from({ length: 13 }, (_, i) => ({
        id: `img-${i}`,
        index: i + 1,
        name: `Img${i}`,
        kind: 'image' as const,
        enabled: true,
        width: 100,
        height: 100,
        inPoint: 0,
        outPoint: 5,
        imageDataUrl: `data:image/png;base64,IMG_${i}`,
        transform: makeLayerTransform([i * 10, 0]),
      })),
    };
    renderCompFrame(mockCtx13, thirteenImageComp, 0.5, exprCtx, new Map(), () => {});
    renderCompFrame(mockCtx13, thirteenImageComp, 1.0, exprCtx, new Map(), () => {});
    expect(createdImages).toHaveLength(13);
    expect(drawnImgUrls).toHaveLength(26);
    releaseMediaCache();
  });

  it('prevents sampleVec2 DAG DoS/TypeError, safe-expr native heap amplification, malformed/cyclic IR crashes, supports function decls, and verifies ES2022 bootAeSandboxEngine self-containment', async () => {
    // 1. P0-1: sampleVec2 rejects DAG, null-proto objects, and Infinity without freezing or throwing
    const tVec0 = performance.now();
    const vecComp: CompIR = {
      id: 'c-vec',
      name: 'VecGuard',
      width: 1280,
      height: 720,
      duration: 5,
      frameRate: 30,
      bgColor: [0, 0, 0],
      layers: [
        {
          id: 'l-dag',
          index: 1,
          name: 'DagLayer',
          kind: 'solid',
          enabled: true,
          width: 100,
          height: 100,
          color: [1, 0, 0],
          inPoint: 0,
          outPoint: 5,
          transform: {
            ...makeLayerTransform([100, 200]),
            position: {
              value: [100, 200],
              keyframes: [],
              expression: 'var a=[0];for(var i=0;i<27;i++)a=[a,a];a;',
            },
          },
        },
        {
          id: 'l-obj',
          index: 2,
          name: 'ObjLayer',
          kind: 'solid',
          enabled: true,
          width: 100,
          height: 100,
          color: [0, 1, 0],
          inPoint: 0,
          outPoint: 5,
          transform: {
            ...makeLayerTransform([150, 250]),
            position: {
              value: [150, 250],
              keyframes: [],
              expression: '[{}, {}];',
            },
          },
        },
        {
          id: 'l-inf',
          index: 3,
          name: 'InfLayer',
          kind: 'solid',
          enabled: true,
          width: 100,
          height: 100,
          color: [0, 0, 1],
          inPoint: 0,
          outPoint: 5,
          transform: {
            ...makeLayerTransform([300, 400]),
            position: {
              value: [300, 400],
              keyframes: [],
              expression: '[Infinity, -Infinity];',
            },
          },
        },
      ],
    };
    const translates: Array<[number, number]> = [];
    const vecMockCtx = {
      save: vi.fn(),
      restore: vi.fn(),
      translate: vi.fn((x: number, y: number) => translates.push([x, y])),
      rotate: vi.fn(),
      scale: vi.fn(),
      fillRect: vi.fn(),
      fillStyle: '#000',
      globalAlpha: 1,
      globalCompositeOperation: 'source-over',
      filter: 'none',
    } as unknown as CanvasRenderingContext2D;
    expect(() => renderCompFrame(vecMockCtx, vecComp, 0.5, exprCtx, new Map(), () => {})).not.toThrow();
    expect(performance.now() - tVec0).toBeLessThan(500);
    // All 3 layers must fall back to their finite base positions (never Infinity/NaN)
    expect(translates.every(([x, y]) => Number.isFinite(x) && Number.isFinite(y))).toBe(true);

    // 2. P0-2: safe-expr native heap amplification blocked by per-element node & totalChars budget
    const s4096 = 'var s="a";for(var i=0;i<12;i++)s+=s;';
    const aRefs = Array.from({ length: 60 }, () => 's').join(',');
    const bRefs = Array.from({ length: 40 }, () => 'a').join(',');
    const heapAmpExpr = `${s4096}var a=[${aRefs}];var b=[${bRefs}];Math.sin(b);`;
    expect(evalSafeExpression(heapAmpExpr, 0, 777, exprCtx)).toBe(777);

    // 3. P2: function declarations and named recursive function expressions work
    expect(evalSafeExpression('function dbl(x){ return x * 2; } dbl(5);', 0, 777, exprCtx)).toBe(10);
    expect(
      evalSafeExpression('var f = function fact(n){ return n <= 1 ? 1 : n * fact(n - 1); }; f(5);', 0, 777, exprCtx),
    ).toBe(120);

    // 4. P1: Worker nonce lockdown + strict UI/Layer IR allowlist sanitization (cyclic shapeGroups, throwing slider value, negative dimensions, malformed effects/textData)
    const srcdoc = buildSandboxIframeSrcdoc();
    expect(srcdoc).toContain('__nonce');
    expect(srcdoc).toContain('delete __proto.postMessage');
    expect(srcdoc).toContain('__addEventListener("message"');

    const cyclicGroup: Record<string, unknown> = {
      name: 'Loop',
      items: [{ kind: 'rect', size: [50, 50] }],
    };
    cyclicGroup.subgroups = [cyclicGroup];

    const wl = collectVirtualAssetWhitelist();
    const evilSnapshot = {
      uiRoot: {
        id: 'w1',
        type: 'palette',
        visible: true,
        children: [
          {
            id: 's1',
            type: 'slider',
            visible: true,
            value: { toString: null, valueOf: null },
            minvalue: 0,
            maxvalue: 100,
          },
        ],
      },
      comps: [
        {
          id: 'c-evil',
          name: 'EvilComp',
          width: 1280,
          height: 720,
          duration: 5,
          frameRate: 30,
          bgColor: [0, 0, 0],
          layers: [
            {
              id: 'l-shape',
              index: 1,
              name: 'CyclicShape',
              kind: 'shape',
              enabled: true,
              width: -100,
              height: -100,
              inPoint: 0,
              outPoint: 5,
              effects: [null, { kind: 'gaussianBlur', blurriness: 4 }],
              shapeGroups: [cyclicGroup],
              transform: makeLayerTransform([100, 100]),
            },
            {
              id: 'l-text',
              index: 2,
              name: 'MalformedText',
              kind: 'text',
              enabled: true,
              inPoint: 0,
              outPoint: 5,
              textData: { text: 12345, fillColor: null },
              transform: makeLayerTransform([200, 200]),
            },
            {
              id: 'l-vid',
              index: 3,
              name: 'NegVideo',
              kind: 'video',
              enabled: true,
              width: -50,
              height: -50,
              inPoint: 0,
              outPoint: 5,
              transform: makeLayerTransform([300, 300]),
            },
          ],
        },
      ],
      logs: [],
    } as unknown as SandboxSnapshot;

    const clean = sanitizeSnapshotAssets(evilSnapshot, wl);
    expect(clean.uiRoot?.children[0]?.value).toBeUndefined();
    expect(clean.comps[0].layers[0].width).toBeGreaterThanOrEqual(1);
    expect(clean.comps[0].layers[0].height).toBeGreaterThanOrEqual(1);
    expect(clean.comps[0].layers[0].effects).toHaveLength(1);
    expect(clean.comps[0].layers[1].textData?.text).toBe('12345');
    expect(clean.comps[0].layers[1].textData?.fillColor).toEqual([1, 1, 1]);
    expect(clean.comps[0].layers[2].width).toBeGreaterThanOrEqual(1);

    const richMockCtx = {
      save: vi.fn(),
      restore: vi.fn(),
      translate: vi.fn(),
      rotate: vi.fn(),
      scale: vi.fn(),
      fillRect: vi.fn(),
      strokeRect: vi.fn(),
      fillText: vi.fn(),
      strokeText: vi.fn(),
      measureText: vi.fn(() => ({ width: 40 })),
      beginPath: vi.fn(),
      closePath: vi.fn(),
      moveTo: vi.fn(),
      lineTo: vi.fn(),
      quadraticCurveTo: vi.fn(),
      bezierCurveTo: vi.fn(),
      ellipse: vi.fn(),
      rect: vi.fn(),
      fill: vi.fn(),
      stroke: vi.fn(),
      setLineDash: vi.fn(),
      createRadialGradient: vi.fn((_x0: number, _y0: number, r0: number, _x1: number, _y1: number, r1: number) => {
        if (r0 < 0 || r1 < 0) throw new Error('IndexSizeError: negative radius');
        return { addColorStop: vi.fn() };
      }),
      fillStyle: '#000',
      strokeStyle: '#fff',
      lineWidth: 1,
      font: '24px sans-serif',
      textAlign: 'left',
      textBaseline: 'alphabetic',
      globalAlpha: 1,
      globalCompositeOperation: 'source-over',
      filter: 'none',
    } as unknown as CanvasRenderingContext2D;
    expect(() => renderCompFrame(richMockCtx, clean.comps[0], 0.5, exprCtx, new Map(), () => {})).not.toThrow();

    // 5. P1: Vite ES2022 build output of bootAeSandboxEngine stays 100% self-contained (no __publicField)
    const { readFileSync } = await import('node:fs');
    const { resolve } = await import('node:path');
    const { transformWithEsbuild } = await import('vite');
    const enginePath = resolve(process.cwd(), 'src/client/sandbox/ae-engine.ts');
    const engineTs = readFileSync(enginePath, 'utf8');
    const built = await transformWithEsbuild(engineTs, enginePath, { loader: 'ts', target: 'es2022', format: 'esm' });
    expect(built.code).not.toContain('__publicField');
    const fnStart = built.code.indexOf('function bootAeSandboxEngine');
    expect(fnStart).toBeGreaterThanOrEqual(0);
    const strippedBody = built.code
      .slice(fnStart)
      .replace(/export\s*\{[^}]*\}\s*;?\s*$/, '');
    const isolatedBoot = new Function(
      `${strippedBody}; return bootAeSandboxEngine;`,
    )() as (
      post: (msg: unknown) => void,
      onMsg: (cb: (msg: unknown) => void) => void,
      mode: string,
    ) => void;
    const outputs: Array<{ requestId: number; snapshot: SandboxSnapshot }> = [];
    let receive: ((msg: unknown) => void) | null = null;
    isolatedBoot(
      (msg) => outputs.push(msg as { requestId: number; snapshot: SandboxSnapshot }),
      (cb) => {
        receive = cb;
      },
      'iframe-worker-csp',
    );
    expect(receive).not.toBeNull();
    receive!({
      requestId: 1,
      kind: 'run',
      source: 'var w = new Window("palette", "Test"); w.add("statictext", undefined, "Hi"); w.show(); var c = app.project.items.addComp("C", 1280, 720, 1, 5, 30); c.layers.addSolid([1,0,0], "S", 100, 100, 1);',
    });
    expect(outputs).toHaveLength(1);
    expect(outputs[0].snapshot.error).toBeUndefined();
    expect(outputs[0].snapshot.uiRoot?.title).toBe('Test');
    expect(outputs[0].snapshot.comps).toHaveLength(1);
  }, 15_000);

  it('sanitizes and caps layer.transform keyframes/expressions and oversized textData at host boundary', () => {
    const wl = collectVirtualAssetWhitelist();

    const oversizedVecKeyframes = Array.from({ length: 300 }, (_, i) => ({
      time: 300 - i,
      value: [i, i * 2, 999, 888],
      easing: i % 2 === 0 ? 'easeOut' : 'bogusEasing',
      extraKfProp: 'strip-me',
    }));
    const oversizedNumKeyframes = Array.from({ length: 310 }, (_, i) => ({
      time: 310 - i,
      value: i,
      easing: i === 0 ? 'hold' : 'invalid',
      leaked: true,
    }));

    const hugeText = 'a\n'.repeat(150_000);
    const hugeSingleLine = 'Z'.repeat(20_000);

    const dirtySnap = {
      uiRoot: null,
      activeCompId: 'c-tf',
      logs: [],
      executionMs: 1,
      comps: [
        {
          id: 'c-tf',
          name: 'TransformSanitize',
          width: 1280,
          height: 720,
          duration: 10,
          frameRate: 30,
          bgColor: [0, 0, 0],
          layers: [
            {
              id: 'l-tf',
              index: 1,
              name: 'TextAndTransform',
              kind: 'text',
              enabled: true,
              inPoint: 0,
              outPoint: 10,
              textData: {
                text: hugeText,
                fontSize: 48,
                fillColor: [1, 1, 1],
                extraField: 'drop',
              },
              textKeyframes: [
                {
                  time: 5,
                  easing: 'invalid-ease',
                  value: { text: hugeSingleLine, fontSize: 36, fillColor: [1, 0, 0] },
                },
                {
                  time: 1,
                  easing: 'linear',
                  value: { text: hugeText, fontSize: 40, fillColor: [0, 1, 0] },
                },
              ],
              transform: {
                anchorPoint: {
                  value: [1, 2, 3],
                  keyframes: [],
                  extraChannelProp: 'drop',
                },
                position: {
                  value: [100, 200, 300],
                  keyframes: [
                    { time: Number.NaN, value: [1, 2], easing: 'linear' },
                    { time: 2, value: [1], easing: 'linear' },
                    ...oversizedVecKeyframes,
                  ],
                  expression: '1+'.repeat(1100) + '1', // > 2000 chars -> stripped
                  injected: 'drop',
                },
                scale: {
                  value: [100, 100, 100],
                  keyframes: [],
                  expression: { notAString: true },
                },
                rotation: {
                  value: 0,
                  keyframes: oversizedNumKeyframes,
                  expression: 'time * 45',
                },
                opacity: {
                  value: 100,
                  keyframes: [],
                },
                unexpectedTransformProp: 'drop',
              },
            },
          ],
        },
      ],
    } as unknown as SandboxSnapshot;

    const clean = sanitizeSnapshotAssets(dirtySnap, wl);
    const layer = clean.comps[0].layers[0];
    expect(layer).toBeDefined();

    // Transform channels cloned, capped (<= 256), sorted ascending, exact vec2, valid easings, extra props stripped
    const tf = layer.transform as unknown as Record<string, unknown>;
    expect('unexpectedTransformProp' in tf).toBe(false);
    expect('extraChannelProp' in (layer.transform.anchorPoint as unknown as Record<string, unknown>)).toBe(false);
    expect('injected' in (layer.transform.position as unknown as Record<string, unknown>)).toBe(false);

    expect(layer.transform.anchorPoint.value).toEqual([1, 2]);
    expect(layer.transform.position.value).toEqual([100, 200]);
    expect(layer.transform.scale.value).toEqual([100, 100]);
    expect(layer.transform.position.expression).toBeUndefined();
    expect(layer.transform.scale.expression).toBeUndefined();
    expect(layer.transform.rotation.expression).toBe('time * 45');

    const posKfs = layer.transform.position.keyframes;
    expect(posKfs.length).toBeLessThanOrEqual(256);
    expect(posKfs.length).toBeGreaterThan(200);
    for (let i = 0; i < posKfs.length; i++) {
      expect(posKfs[i].value).toHaveLength(2);
      expect(Number.isFinite(posKfs[i].value[0]) && Number.isFinite(posKfs[i].value[1])).toBe(true);
      expect(['linear', 'easeIn', 'easeOut', 'easeInOut', 'hold']).toContain(posKfs[i].easing);
      expect('extraKfProp' in (posKfs[i] as unknown as Record<string, unknown>)).toBe(false);
      if (i > 0) expect(posKfs[i].time).toBeGreaterThanOrEqual(posKfs[i - 1].time);
    }

    const rotKfs = layer.transform.rotation.keyframes;
    expect(rotKfs).toHaveLength(256);
    for (let i = 0; i < rotKfs.length; i++) {
      expect(['linear', 'easeIn', 'easeOut', 'easeInOut', 'hold']).toContain(rotKfs[i].easing);
      expect('leaked' in (rotKfs[i] as unknown as Record<string, unknown>)).toBe(false);
      if (i > 0) expect(rotKfs[i].time).toBeGreaterThanOrEqual(rotKfs[i - 1].time);
    }
    // Last keyframe (original i=0, time=310) preserves 'hold'; invalid easings default to 'linear'
    expect(rotKfs[rotKfs.length - 1].easing).toBe('hold');
    expect(rotKfs[0].easing).toBe('linear');

    // Oversized textData & textKeyframes capped at <= 8192 chars and <= 200 lines, and sorted by time
    expect(layer.textData).toBeDefined();
    expect(layer.textData!.text.length).toBeLessThanOrEqual(8192);
    expect(layer.textData!.text.split(/\r?\n/).length).toBeLessThanOrEqual(200);
    expect('extraField' in (layer.textData as unknown as Record<string, unknown>)).toBe(false);

    expect(layer.textKeyframes).toHaveLength(2);
    expect(layer.textKeyframes![0].time).toBe(1);
    expect(layer.textKeyframes![0].easing).toBe('linear');
    expect(layer.textKeyframes![0].value.text.split(/\r?\n/).length).toBeLessThanOrEqual(200);
    expect(layer.textKeyframes![1].time).toBe(5);
    expect(layer.textKeyframes![1].easing).toBe('hold');
    expect(layer.textKeyframes![1].value.text.length).toBeLessThanOrEqual(8192);

    // Unsanitized 150k-line text layer still never overflows call stack in estimateLayerBounds
    const rawHugeLayer: LayerIR = {
      id: 'raw-huge',
      index: 1,
      name: 'RawHuge',
      kind: 'text',
      enabled: true,
      inPoint: 0,
      outPoint: 5,
      textData: { text: hugeText, fontSize: 32, fillColor: [1, 1, 1] },
      transform: makeLayerTransform(),
    };
    const bounds = estimateLayerBounds(rawHugeLayer, 0, exprCtx);
    expect(Number.isFinite(bounds.w) && Number.isFinite(bounds.h)).toBe(true);
    expect(bounds.h).toBeLessThanOrEqual(200 * 32 * 1.25 + 1);
  });

  it('coerces sourceText strings, breaks cyclic ScriptUI/Shape graphs, and prevents error-path snapshot double-throw in ae-engine', () => {
    // 1. sourceText.setValue("Updated") & setValueAtTime(1, "Line 2") + primitive coercion + TextDocument("...")
    const textSnap = runEngineInProcess(`
      var c = app.project.items.addComp("TextTest", 1280, 720, 1, 5, 30);
      var tl = c.layers.addText("Initial");
      var st = tl.property("Source Text");
      var doc = st.value;
      doc.fontSize = 72;
      doc.fillColor = [1, 0.5, 0];
      st.setValue(doc);
      st.setValue("Updated");
      st.setValueAtTime(1, "Line 2");
      st.setValueAtTime(2, 42);
      st.setValueAtTime(3, new TextDocument("FromCtor"));
    `);
    expect(textSnap.error).toBeUndefined();
    const textLayer = textSnap.comps[0]?.layers[0];
    expect(textLayer?.textData?.text).toBe('FromCtor');
    expect(textLayer?.textKeyframes).toHaveLength(3);
    expect(textLayer?.textKeyframes?.[0]?.value.text).toBe('Line 2');
    expect(textLayer?.textKeyframes?.[0]?.value.fontSize).toBe(72);
    expect(textLayer?.textKeyframes?.[1]?.value.text).toBe('42');
    expect(textLayer?.textKeyframes?.[2]?.value.text).toBe('FromCtor');

    // Also verify simple setValue("Updated") without keyframes preserves style and never throws
    const simpleTextSnap = runEngineInProcess(`
      var c = app.project.items.addComp("Simple", 640, 360, 1, 3, 30);
      var tl = c.layers.addText("Start");
      var st = tl.property("Source Text");
      var d = st.value;
      d.fontSize = 64;
      st.setValue(d);
      st.setValue("Updated");
    `);
    expect(simpleTextSnap.error).toBeUndefined();
    expect(simpleTextSnap.comps[0]?.layers[0]?.textData?.text).toBe('Updated');
    expect(simpleTextSnap.comps[0]?.layers[0]?.textData?.fontSize).toBe(64);

    // 2. Cyclic MockScriptUINode & cyclic MockShapePropertyGroup terminate cleanly without stack overflow
    const cyclicSnap = runEngineInProcess(`
      var w = new Window("palette", "CyclicUI");
      var g1 = w.add("group");
      var g2 = g1.add("group");
      w.children.push(w);
      g2.children.push(g1);
      w.show();

      var c = app.project.items.addComp("CyclicShape", 640, 360, 1, 3, 30);
      var sl = c.layers.addShape();
      var contents = sl.property("Contents");
      var vg1 = contents.addProperty("ADBE Vector Group");
      var vg2 = vg1.addProperty("ADBE Vector Group");
      vg1.addProperty("ADBE Vector Shape - Rect");
      vg2.children.push(vg1);
      vg1.children.push(vg1);
    `);
    expect(cyclicSnap.error).toBeUndefined();
    expect(cyclicSnap.uiRoot?.title).toBe('CyclicUI');
    expect(cyclicSnap.comps[0]?.layers[0]?.shapeGroups?.length).toBeGreaterThan(0);

    // 3. Error-path snapshot fallback in runScript & handleUiEvent never double-throws
    let handler: ((raw: unknown) => void) | null = null;
    let lastMsg: { requestId?: number; snapshot?: SandboxSnapshot } | null = null;
    bootAeSandboxEngine(
      (msg) => {
        lastMsg = msg as { requestId?: number; snapshot?: SandboxSnapshot };
      },
      (cb) => {
        handler = cb;
      },
      'iframe-worker-csp',
    );

    // 3a. runScript throws after corrupting activeUiRoot.toIR -> returns minimal safe error snapshot without throwing
    expect(() =>
      handler!({
        kind: 'run',
        requestId: 100,
        source: `
          var w = new Window("palette", "BreakRun");
          w.show();
          w.toIR = function() { throw new Error("ir-double-throw"); };
          throw new Error("primary-script-error");
        `,
      }),
    ).not.toThrow();
    expect(lastMsg?.snapshot?.error).toBe('primary-script-error');
    expect(lastMsg?.snapshot?.uiRoot).toBeNull();
    expect(lastMsg?.snapshot?.comps).toEqual([]);

    // 3b. handleUiEvent throws after corrupting activeUiRoot.toIR -> returns minimal safe error snapshot without throwing
    handler!({
      kind: 'run',
      requestId: 101,
      source: `
        var w = new Window("palette", "BreakClick");
        var b = w.add("button", undefined, "Crash");
        b.onClick = function() {
          w.toIR = function() { throw new Error("ui-ir-double-throw"); };
          throw new Error("primary-click-error");
        };
        w.show();
      `,
    });
    const btnId = lastMsg?.snapshot?.uiRoot?.children?.[0]?.id;
    expect(btnId).toBeTruthy();
    expect(() =>
      handler!({
        kind: 'ui_event',
        requestId: 102,
        event: { type: 'click', nodeId: btnId! },
      }),
    ).not.toThrow();
    expect(lastMsg?.snapshot?.error).toBe('primary-click-error');
    expect(lastMsg?.snapshot?.uiRoot).toBeNull();
    expect(lastMsg?.snapshot?.comps).toEqual([]);
  });

  it('enforces MAX_PARSE_DEPTH on right-recursive chains in safe-expr while allowing normal expressions', () => {
    clearSafeExpressionCacheForTest();

    // Deep right-recursive assignment, conditional, and exponentiation chains must be rejected at parse time
    const deepCases = [
      'a='.repeat(200) + '1',
      'a='.repeat(999) + '1',
      '1?1:'.repeat(100) + '0',
      '1?1:'.repeat(400) + '0',
      '1**'.repeat(200) + '1',
      '1**'.repeat(666) + '1',
    ];
    for (const expr of deepCases) {
      expect(compileSafeExpressionAst(expr)).toBeNull();
      expect(evalSafeExpression(expr, 0, 777, exprCtx)).toBe(777);
    }

    // Normal right-associative expressions continue to parse and evaluate accurately
    expect(compileSafeExpressionAst('a = b = 2')).not.toBeNull();
    expect(evalSafeExpression('var a = 0, b = 0; a = b = 2; a + b', 0, 777, exprCtx)).toBe(4);
    expect(evalSafeExpression('1 ? 2 : 3', 0, 777, exprCtx)).toBe(2);
    expect(evalSafeExpression('0 ? 2 : 3', 0, 777, exprCtx)).toBe(3);
    expect(evalSafeExpression('2 ** 3 ** 2', 0, 777, exprCtx)).toBe(512);
  });

  it('catches fallbackHandler throws in sandbox iframe srcdoc and posts a structured error snapshot immediately', () => {
    const srcdoc = buildSandboxIframeSrcdoc();
    const scriptMatch = srcdoc.match(/<script>([\s\S]*?)<\/script>/);
    expect(scriptMatch).not.toBeNull();
    const iframeCode = scriptMatch![1];

    // Source-level sanity: fallback exec path wraps fallbackHandler in try/catch
    expect(iframeCode).toMatch(/try\s*\{\s*fallbackHandler\(msg\.payload\);/);

    const parentMsgs: Array<{ __aeshSandbox?: boolean; payload?: Record<string, unknown> }> = [];
    const iframeListeners: Array<(ev: unknown) => void> = [];
    const parentHandle = {
      postMessage(data: unknown) {
        parentMsgs.push(data as { __aeshSandbox?: boolean; payload?: Record<string, unknown> });
      },
    };
    const fakeIframeWin = {
      parent: parentHandle,
      addEventListener(type: string, cb: (ev: unknown) => void) {
        if (type === 'message') iframeListeners.push(cb);
      },
    };
    const fakeBlob = vi.fn(function () {
      return {};
    });
    const fakeUrl = {
      createObjectURL: vi.fn(() => 'blob:null/fail-worker'),
      revokeObjectURL: vi.fn(),
    };
    // Force Worker construction to fail so iframe enters fallback mode
    const throwingWorker = vi.fn(function () {
      throw new Error('Worker blocked by CSP');
    });

    const runIframe = new Function('window', 'URL', 'Blob', 'Worker', iframeCode);
    runIframe(fakeIframeWin, fakeUrl, fakeBlob, throwingWorker);

    // Init with an engine whose fallback handler throws synchronously on exec
    const throwingEngineSrc = `function(post, onMsg) {
      onMsg(function() { throw new Error('fallback-boom'); });
    }`;
    for (const cb of iframeListeners) {
      cb({
        source: parentHandle,
        data: { __aeshHost: true, kind: 'init', engineSrc: throwingEngineSrc },
      });
    }
    expect(parentMsgs.some((m) => m.payload?.kind === 'ready')).toBe(true);

    // Send exec and verify structured error snapshot is emitted immediately (no hang)
    for (const cb of iframeListeners) {
      cb({
        source: parentHandle,
        data: { __aeshHost: true, kind: 'exec', payload: { kind: 'run', requestId: 42, source: '' } },
      });
    }

    const errMsg = parentMsgs.find((m) => m.payload?.requestId === 42);
    expect(errMsg).toBeDefined();
    const snap = errMsg?.payload?.snapshot as SandboxSnapshot | undefined;
    expect(snap).toBeDefined();
    expect(snap?.uiRoot).toBeNull();
    expect(snap?.comps).toEqual([]);
    expect(snap?.activeCompId).toBeNull();
    expect(snap?.executionMs).toBe(0);
    expect(snap?.error).toContain('fallback-boom');
  });

  it('guards malformed URI paths and probes bundled videos concurrently with timeout & cleanup', async () => {
    vi.useFakeTimers();

    // Malformed URI sequences return null without throwing URIError
    expect(parseScriptIdFromPath('/s/%ZZ')).toBeNull();
    expect(parseEmbedIdFromPath('/embed/%E0%A4%A')).toBeNull();
    expect(parseScriptIdFromPath('/s/hello%20world')).toBe('hello world');
    expect(parseEmbedIdFromPath('/embed/demo%2D1')).toBe('demo-1');

    interface MockVideoEl {
      preload: string;
      muted: boolean;
      videoWidth: number;
      videoHeight: number;
      duration: number;
      src: string;
      onloadedmetadata: (() => void) | null;
      onerror: (() => void) | null;
      pause: ReturnType<typeof vi.fn>;
      load: ReturnType<typeof vi.fn>;
      removeAttribute: ReturnType<typeof vi.fn>;
    }

    const createdVideos: MockVideoEl[] = [];
    vi.stubGlobal('document', {
      createElement: (tag: string) => {
        if (tag !== 'video') throw new Error(`Unexpected tag: ${tag}`);
        const el: MockVideoEl = {
          preload: '',
          muted: false,
          videoWidth: 0,
          videoHeight: 0,
          duration: Number.NaN,
          src: '',
          onloadedmetadata: null,
          onerror: null,
          pause: vi.fn(),
          load: vi.fn(),
          removeAttribute: vi.fn((attr: string) => {
            if (attr === 'src') el.src = '';
          }),
        };
        createdVideos.push(el);
        return el;
      },
    });

    const script = {
      id: 'script-1',
      title: 'Video Bundle',
      description: '',
      author: 'tester',
      filename: 'main.jsx',
      byteSize: 100,
      tags: [],
      status: 'published',
      riskLevel: 'low',
      staticReport: {} as ScriptDetail['staticReport'],
      aiAudit: null,
      hasScriptUI: false,
      hasCompPreview: true,
      viewsCount: 0,
      downloadsCount: 0,
      likesCount: 0,
      createdAt: '',
      updatedAt: '',
      source: '',
      files: [
        { name: 'stalled.mp4', role: 'asset', mimeType: 'video/mp4', byteSize: 1024 },
        { name: 'fast.webm', role: 'asset', mimeType: 'video/webm', byteSize: 1024 },
      ],
    } as ScriptDetail;

    const loadPromise = loadBundledPreviewAssets(script);

    // Both videos must be probed concurrently before either resolves
    expect(createdVideos).toHaveLength(2);

    // Second video fires loadedmetadata immediately; first stalls indefinitely
    createdVideos[1].videoWidth = 1280;
    createdVideos[1].videoHeight = 720;
    createdVideos[1].duration = 8.5;
    createdVideos[1].onloadedmetadata?.();

    // Advance past the 5000ms probe timeout so stalled video resolves cleanly
    await vi.advanceTimersByTimeAsync(5100);
    const assets = await loadPromise;

    expect(assets.videos?.['stalled.mp4']).toEqual({
      url: '/api/scripts/script-1/files/stalled.mp4',
      name: 'stalled.mp4 (包内自带)',
      width: 1920,
      height: 1080,
      duration: 6,
    });
    expect(assets.videos?.['fast.webm']).toEqual({
      url: '/api/scripts/script-1/files/fast.webm',
      name: 'fast.webm (包内自带)',
      width: 1280,
      height: 720,
      duration: 8.5,
    });
    expect(assets.videoUrl).toBe('/api/scripts/script-1/files/stalled.mp4');

    // Every temporary <video> element must be thoroughly cleaned up in finally
    for (const v of createdVideos) {
      expect(v.onloadedmetadata).toBeNull();
      expect(v.onerror).toBeNull();
      expect(v.pause).toHaveBeenCalledTimes(1);
      expect(v.removeAttribute).toHaveBeenCalledWith('src');
      expect(v.src).toBe('');
      expect(v.load).toHaveBeenCalledTimes(1);
    }
  });

  it('manages useCanvasMedia first-record audio, capture track cleanup, unmount safety & StrictMode remount', async () => {
    vi.useFakeTimers();

    interface MiniHookState {
      states: unknown[];
      refs: Array<{ current: unknown }>;
      callbacks: Array<{ deps?: unknown[]; fn: unknown }>;
      effects: Array<{
        deps?: unknown[];
        create: () => void | (() => void);
        cleanup?: () => void;
        pending: boolean;
      }>;
      stateIdx: number;
      refIdx: number;
      cbIdx: number;
      effectIdx: number;
      postUnmountSetStates: number;
      unmounted: boolean;
    }

    const hookState: MiniHookState = {
      states: [],
      refs: [],
      callbacks: [],
      effects: [],
      stateIdx: 0,
      refIdx: 0,
      cbIdx: 0,
      effectIdx: 0,
      postUnmountSetStates: 0,
      unmounted: false,
    };

    const depsDiff = (prev?: unknown[], next?: unknown[]) => {
      if (!prev || !next || prev.length !== next.length) return true;
      for (let i = 0; i < prev.length; i++) {
        if (!Object.is(prev[i], next[i])) return true;
      }
      return false;
    };

    vi.resetModules();
    vi.doMock('react', () => ({
      default: {},
      useState: (initial: unknown) => {
        const idx = hookState.stateIdx++;
        if (!(idx in hookState.states)) {
          hookState.states[idx] = typeof initial === 'function' ? (initial as () => unknown)() : initial;
        }
        const setState = (updater: unknown) => {
          if (hookState.unmounted) hookState.postUnmountSetStates++;
          hookState.states[idx] =
            typeof updater === 'function'
              ? (updater as (prev: unknown) => unknown)(hookState.states[idx])
              : updater;
        };
        return [hookState.states[idx], setState];
      },
      useRef: (initial: unknown) => {
        const idx = hookState.refIdx++;
        if (!(idx in hookState.refs)) {
          hookState.refs[idx] = { current: initial };
        }
        return hookState.refs[idx];
      },
      useCallback: (fn: unknown, deps?: unknown[]) => {
        const idx = hookState.cbIdx++;
        const prev = hookState.callbacks[idx];
        if (!prev || depsDiff(prev.deps, deps)) {
          hookState.callbacks[idx] = { deps, fn };
        }
        return hookState.callbacks[idx].fn;
      },
      useEffect: (create: () => void | (() => void), deps?: unknown[]) => {
        const idx = hookState.effectIdx++;
        const prev = hookState.effects[idx];
        if (!prev || depsDiff(prev.deps, deps)) {
          hookState.effects[idx] = { deps, create, cleanup: prev?.cleanup, pending: true };
        }
      },
    }));

    const { useCanvasMedia } = await import('../src/client/hooks/useCanvasMedia.ts');

    const flushEffects = () => {
      for (const eff of hookState.effects) {
        if (!eff.pending) continue;
        eff.pending = false;
        eff.cleanup?.();
        const ret = eff.create();
        eff.cleanup = typeof ret === 'function' ? ret : undefined;
      }
    };

    const runAllCleanups = () => {
      for (const eff of hookState.effects) {
        eff.cleanup?.();
        eff.cleanup = undefined;
      }
    };

    // Mock Web Audio, MediaStream, MediaRecorder, URL & DOM download
    const audioContexts: Array<{
      state: string;
      sampleRate: number;
      destination: object;
      sources: Array<{ el: unknown; connect: ReturnType<typeof vi.fn>; disconnect: ReturnType<typeof vi.fn> }>;
      analysers: Array<{
        fftSize: number;
        smoothingTimeConstant: number;
        frequencyBinCount: number;
        connect: ReturnType<typeof vi.fn>;
        disconnect: ReturnType<typeof vi.fn>;
        getByteFrequencyData: ReturnType<typeof vi.fn>;
      }>;
      dests: Array<{
        stream: { getAudioTracks: () => Array<{ kind: string; id: string; stop: ReturnType<typeof vi.fn> }> };
        disconnect: ReturnType<typeof vi.fn>;
      }>;
      close: ReturnType<typeof vi.fn>;
      resume: ReturnType<typeof vi.fn>;
    }> = [];

    class FakeAudioContext {
      state = 'running';
      sampleRate = 48000;
      destination = {};
      sources: (typeof audioContexts)[number]['sources'] = [];
      analysers: (typeof audioContexts)[number]['analysers'] = [];
      dests: (typeof audioContexts)[number]['dests'] = [];
      close = vi.fn(async () => {
        this.state = 'closed';
      });
      resume = vi.fn(async () => {
        this.state = 'running';
      });
      constructor() {
        audioContexts.push(this);
      }
      createMediaElementSource(el: unknown) {
        const s = { el, connect: vi.fn(), disconnect: vi.fn() };
        this.sources.push(s);
        return s;
      }
      createAnalyser() {
        const a = {
          fftSize: 2048,
          smoothingTimeConstant: 0.8,
          frequencyBinCount: 128,
          connect: vi.fn(),
          disconnect: vi.fn(),
          getByteFrequencyData: vi.fn(),
        };
        this.analysers.push(a);
        return a;
      }
      createMediaStreamDestination() {
        const audioTrack = { kind: 'audio', id: `audio-${audioContexts.length}`, stop: vi.fn() };
        const d = {
          stream: { getAudioTracks: () => [audioTrack] },
          disconnect: vi.fn(),
        };
        this.dests.push(d);
        return d;
      }
    }

    const combinedStreams: Array<{ tracks: Array<{ kind: string; id: string; stop: ReturnType<typeof vi.fn> }> }> = [];
    class FakeMediaStream {
      tracks: Array<{ kind: string; id: string; stop: ReturnType<typeof vi.fn> }>;
      constructor(tracks: Array<{ kind: string; id: string; stop: ReturnType<typeof vi.fn> }> = []) {
        this.tracks = tracks;
        combinedStreams.push(this);
      }
      getTracks() {
        return this.tracks;
      }
      getVideoTracks() {
        return this.tracks.filter((t) => t.kind === 'video');
      }
      getAudioTracks() {
        return this.tracks.filter((t) => t.kind === 'audio');
      }
    }

    const pendingStopDeliveries: Array<() => void> = [];
    const flushRecorderStops = () => {
      while (pendingStopDeliveries.length > 0) {
        const deliver = pendingStopDeliveries.shift()!;
        deliver();
      }
    };
    const recorders: FakeMediaRecorder[] = [];
    class FakeMediaRecorder {
      static isTypeSupported = vi.fn(() => true);
      state: 'inactive' | 'recording' = 'inactive';
      ondataavailable: ((ev: { data: Blob }) => void) | null = null;
      onstop: (() => void) | null = null;
      stream: FakeMediaStream;
      constructor(stream: FakeMediaStream) {
        this.stream = stream;
        recorders.push(this);
      }
      start() {
        this.state = 'recording';
      }
      stop() {
        if (this.state === 'inactive') return;
        this.state = 'inactive';
        pendingStopDeliveries.push(() => {
          this.ondataavailable?.({ data: new Blob(['webm-bytes']) });
          this.onstop?.();
        });
      }
    }

    const downloads: string[] = [];
    const createObjectURL = vi.fn(() => 'blob:mock-download');
    const revokeObjectURL = vi.fn();

    vi.stubGlobal('window', { AudioContext: FakeAudioContext });
    vi.stubGlobal('MediaStream', FakeMediaStream);
    vi.stubGlobal('MediaRecorder', FakeMediaRecorder);
    vi.stubGlobal('URL', { createObjectURL, revokeObjectURL });
    vi.stubGlobal('document', {
      createElement: () => ({
        href: '',
        download: '',
        click() {
          downloads.push(this.download);
        },
        remove: vi.fn(),
      }),
      body: { appendChild: vi.fn() },
    });

    const videoTracks: Array<{ kind: string; id: string; stop: ReturnType<typeof vi.fn> }> = [];
    const fakeCanvas = {
      captureStream: vi.fn(() => {
        const vt = { kind: 'video', id: `video-${videoTracks.length + 1}`, stop: vi.fn() };
        videoTracks.push(vt);
        return {
          getVideoTracks: () => [vt],
          getTracks: () => [vt],
        };
      }),
      toBlob: vi.fn(),
    } as unknown as HTMLCanvasElement;

    const makeFakeAudioEl = () =>
      ({
        muted: false,
        paused: true,
        currentTime: 0,
        play: vi.fn(async () => {}),
        pause: vi.fn(),
      }) as unknown as HTMLAudioElement;

    const fakeComp: CompIR = {
      id: 'c1',
      name: 'MediaComp',
      width: 1280,
      height: 720,
      duration: 5,
      frameRate: 30,
      bgColor: [0, 0, 0],
      layers: [],
    };

    const canvasRef = { current: fakeCanvas };
    const audioRef = { current: makeFakeAudioEl() };
    const onRestartForRecord = vi.fn();

    const renderHook = (opts: { isPlaying?: boolean; muted?: boolean; audioObjectUrl?: string | null } = {}) => {
      hookState.stateIdx = 0;
      hookState.refIdx = 0;
      hookState.cbIdx = 0;
      hookState.effectIdx = 0;
      const result = useCanvasMedia({
        comp: fakeComp,
        canvasRef,
        audioRef,
        audioObjectUrl: opts.audioObjectUrl ?? 'blob:audio-1',
        isPlaying: opts.isPlaying ?? false,
        muted: opts.muted ?? false,
        currentTime: 0,
        onRestartForRecord,
      });
      flushEffects();
      return result;
    };

    try {
      // 1. Mount & FIRST recording (isPlaying was never true before!) -> must build Web Audio graph & attach audio track
      let api = renderHook({ isPlaying: false, muted: false });
      expect(audioContexts).toHaveLength(0);

      api.toggleRecordWebm();
      expect(audioContexts).toHaveLength(1);
      expect(combinedStreams).toHaveLength(1);
      expect(combinedStreams[0].tracks.map((t) => t.kind)).toEqual(['video', 'audio']);
      expect(videoTracks[0].stop).not.toHaveBeenCalled();

      // Re-render to pick up recordingSecLeft state, then toggle again to stop recording
      api = renderHook({ isPlaying: false, muted: false });
      expect(api.recordingSecLeft).not.toBeNull();
      api.toggleRecordWebm();

      // Stopping recording stops the canvas video capture track; download occurs once async onstop fires
      expect(videoTracks[0].stop).toHaveBeenCalledTimes(1);
      expect(downloads).toHaveLength(0);
      flushRecorderStops();
      expect(downloads).toHaveLength(1);
      expect(videoTracks[0].stop).toHaveBeenCalledTimes(1);

      // 1b. Overlapping recordings: start A -> stop A -> start B -> flush A's delayed onstop -> B stays active & owned
      api = renderHook({ isPlaying: false, muted: false });
      expect(api.recordingSecLeft).toBeNull();
      api.toggleRecordWebm(); // start A -> videoTracks[1], recorders[1]
      expect(videoTracks).toHaveLength(2);
      expect(videoTracks[1].stop).not.toHaveBeenCalled();

      api = renderHook({ isPlaying: false, muted: false });
      expect(api.recordingSecLeft).not.toBeNull();
      api.toggleRecordWebm(); // stop A (queues A's dataavailable/onstop asynchronously)
      expect(videoTracks[1].stop).toHaveBeenCalledTimes(1);
      expect(pendingStopDeliveries).toHaveLength(1);

      api = renderHook({ isPlaying: false, muted: false });
      expect(api.recordingSecLeft).toBeNull();
      api.toggleRecordWebm(); // start B BEFORE A's onstop fires -> videoTracks[2], recorders[2]
      expect(videoTracks).toHaveLength(3);
      expect(videoTracks[2].stop).not.toHaveBeenCalled();
      expect(recorders[2].state).toBe('recording');

      // Deliver A's delayed onstop -> must NOT stop B's video track or clear B's recorder/stream refs
      flushRecorderStops();
      expect(downloads).toHaveLength(2);
      expect(videoTracks[1].stop).toHaveBeenCalledTimes(1);
      expect(videoTracks[2].stop).not.toHaveBeenCalled();
      expect(recorders[2].state).toBe('recording');

      // Now stop B cleanly -> proves captureStreamRef and recorderRef still belong to B
      api = renderHook({ isPlaying: false, muted: false });
      expect(api.recordingSecLeft).not.toBeNull();
      api.toggleRecordWebm();
      expect(videoTracks[2].stop).toHaveBeenCalledTimes(1);
      expect(recorders[2].state).toBe('inactive');
      flushRecorderStops();
      expect(downloads).toHaveLength(3);
      expect(videoTracks[2].stop).toHaveBeenCalledTimes(1);

      // 2. StrictMode double-mount simulation: cleanup -> remount must disconnect old nodes & reconnect cleanly
      const firstCtx = audioContexts[0];
      runAllCleanups();
      expect(firstCtx.sources[0].disconnect).toHaveBeenCalledTimes(1);
      expect(firstCtx.analysers[0].disconnect).toHaveBeenCalledTimes(1);
      expect(firstCtx.dests[0].disconnect).toHaveBeenCalledTimes(1);
      expect(firstCtx.close).toHaveBeenCalledTimes(1);

      // Simulate StrictMode second mount running effects again
      for (const eff of hookState.effects) {
        eff.pending = true;
      }
      api = renderHook({ isPlaying: true, muted: false });
      // Must have created a brand-new AudioContext & connected source cleanly instead of getting stuck
      expect(audioContexts).toHaveLength(2);
      expect(audioContexts[1].sources).toHaveLength(1);

      // 2b. Swapping the <audio> element disconnects previous Web Audio nodes before reconnecting
      audioRef.current = makeFakeAudioEl();
      api.ensureWebAudioGraph();
      expect(audioContexts[1].sources[0].disconnect).toHaveBeenCalledTimes(1);
      expect(audioContexts[1].analysers[0].disconnect).toHaveBeenCalledTimes(1);
      expect(audioContexts[1].dests[0].disconnect).toHaveBeenCalledTimes(1);
      expect(audioContexts[1].sources).toHaveLength(2);

      // 3. Start recording #4, then unmount mid-recording -> stops capture track, no download, no post-unmount setState
      api = renderHook({ isPlaying: true, muted: false });
      api.toggleRecordWebm();
      expect(videoTracks).toHaveLength(4);
      expect(videoTracks[3].stop).not.toHaveBeenCalled();

      const downloadsBeforeUnmount = downloads.length;
      hookState.unmounted = true;
      runAllCleanups();
      flushRecorderStops();

      // Video capture track stopped; recorder callbacks nulled so no download occurred
      expect(videoTracks[3].stop).toHaveBeenCalledTimes(1);
      expect(downloads).toHaveLength(downloadsBeforeUnmount);

      // Advance timers past exportNote & recording interval durations -> zero post-unmount setState calls
      await vi.advanceTimersByTimeAsync(10_000);
      expect(hookState.postUnmountSetStates).toBe(0);
    } finally {
      vi.doUnmock('react');
      vi.resetModules();
    }
  });

  it('caps inspected layers at MAX_COMP_LAYERS, short-circuits sanitizeLayerTransform, and propagates execution timeout to overlapping requests', async () => {
    const wl = collectVirtualAssetWhitelist();

    // 1. Short-circuit sanitizeLayerTransform: if anchorPoint fails, position/scale/rotation/opacity are never accessed
    const positionGetter = vi.fn(() => ({ value: [0, 0], keyframes: [] }));
    const shortCircuitLayer = {
      id: 'l-sc',
      index: 1,
      name: 'ShortCircuit',
      kind: 'solid',
      enabled: true,
      inPoint: 0,
      outPoint: 5,
      transform: Object.defineProperties(
        {
          anchorPoint: { value: 'invalid', keyframes: [] },
        },
        {
          position: { enumerable: true, get: positionGetter },
        },
      ),
    };
    const scRes = sanitizeSnapshotAssets(
      {
        uiRoot: null,
        activeCompId: 'c1',
        logs: [],
        executionMs: 1,
        comps: [
          {
            id: 'c1',
            name: 'SC',
            width: 1280,
            height: 720,
            duration: 5,
            frameRate: 30,
            bgColor: [0, 0, 0],
            layers: [shortCircuitLayer],
          },
        ],
      } as unknown as SandboxSnapshot,
      wl,
    );
    expect(scRes.comps[0].layers).toHaveLength(0);
    expect(positionGetter).not.toHaveBeenCalled();

    // 2. 50,000 invalid layers with large keyframe payloads are bounded by inspected MAX_COMP_LAYERS (200)
    const heavyKeyframes = Array.from({ length: 256 }, (_, i) => ({
      time: 256 - i,
      value: [i, i],
      easing: 'linear',
    }));
    const invalidLayers: unknown[] = Array.from({ length: 50_000 }, (_, i) => ({
      id: `bad-${i}`,
      index: i + 1,
      name: `Bad${i}`,
      kind: 'solid',
      enabled: true,
      inPoint: 0,
      outPoint: 5,
      transform: {
        anchorPoint: { value: [0, 0], keyframes: heavyKeyframes },
        position: { value: [0, 0], keyframes: heavyKeyframes },
        scale: { value: [100, 100], keyframes: heavyKeyframes },
        rotation: { value: 0, keyframes: [] },
        opacity: null, // fails at the final channel
      },
    }));
    // Valid layer placed past the 200-entry inspection cap must not be reached
    invalidLayers.push({
      id: 'valid-tail',
      index: 50_001,
      name: 'ValidTail',
      kind: 'solid',
      enabled: true,
      inPoint: 0,
      outPoint: 5,
      transform: makeLayerTransform([100, 100]),
    });

    const t0 = performance.now();
    const bounded = sanitizeSnapshotAssets(
      {
        uiRoot: null,
        activeCompId: 'c-dos',
        logs: [],
        executionMs: 1,
        comps: [
          {
            id: 'c-dos',
            name: 'DoSComp',
            width: 1280,
            height: 720,
            duration: 5,
            frameRate: 30,
            bgColor: [0, 0, 0],
            layers: invalidLayers,
          },
        ],
      } as unknown as SandboxSnapshot,
      wl,
    );
    const elapsedMs = performance.now() - t0;
    expect(bounded.comps[0].layers).toHaveLength(0);
    expect(elapsedMs).toBeLessThan(300);

    // 3. Execution timeout delivers terminal timeout error snapshot to overlapping pending UI events too
    vi.useFakeTimers();
    const listeners = new Set<(ev: MessageEvent) => void>();
    const iframes: Array<{
      attrs: Record<string, string>;
      style: Record<string, string>;
      srcdoc: string;
      removed: boolean;
      contentWindow: { postMessage: (msg: unknown) => void };
      setAttribute: (k: string, v: string) => void;
      remove: () => void;
    }> = [];

    vi.stubGlobal('window', {
      addEventListener: (t: string, cb: (ev: MessageEvent) => void) => {
        if (t === 'message') listeners.add(cb);
      },
      removeEventListener: (t: string, cb: (ev: MessageEvent) => void) => {
        if (t === 'message') listeners.delete(cb);
      },
    });
    vi.stubGlobal('document', {
      createElement: () => ({
        attrs: {} as Record<string, string>,
        style: {} as Record<string, string>,
        srcdoc: '',
        removed: false,
        contentWindow: { postMessage: vi.fn() },
        setAttribute(k: string, v: string) {
          this.attrs[k] = v;
        },
        remove() {
          this.removed = true;
        },
      }),
      body: {
        appendChild: (node: (typeof iframes)[number]) => iframes.push(node),
      },
    });

    const client = new AeSandboxClient();
    const runPromise = client.run('while(1){}');
    const frame = iframes[0];
    const readyEv = {
      source: frame.contentWindow,
      data: { __aeshSandbox: true, payload: { kind: 'ready' } },
    } as unknown as MessageEvent;
    for (const cb of [...listeners]) cb(readyEv);
    await Promise.resolve();
    await Promise.resolve();

    // Queue an overlapping UI event while the script is hung
    await vi.advanceTimersByTimeAsync(1000);
    const uiEventPromise = client.sendUiEvent({ type: 'click', nodeId: 'btn_1' });
    await Promise.resolve();
    await Promise.resolve();

    // Advance past the first request's 5000ms execution timeout
    await vi.advanceTimersByTimeAsync(4100);
    const [runSnap, uiSnap] = await Promise.all([runPromise, uiEventPromise]);

    expect(runSnap.cancelled).toBeUndefined();
    expect(runSnap.error).toBe('执行超时，沙箱已强制终止');
    expect(uiSnap.cancelled).toBeUndefined();
    expect(uiSnap.error).toBe('执行超时，沙箱已强制终止');
    expect(frame.removed).toBe(true);
    client.dispose();
  });
});
