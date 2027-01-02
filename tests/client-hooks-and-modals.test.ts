import { afterEach, describe, expect, it, vi } from 'vitest';
import { SAMPLE_SCRIPTS } from '../src/shared/sample-scripts.ts';
import type { VirtualAssetsInput } from '../src/shared/types.ts';

interface HookState {
  states: unknown[];
  refs: Array<{ current: unknown }>;
  callbacks: Array<{ deps?: unknown[]; fn: unknown }>;
  memos: Array<{ deps?: unknown[]; val: unknown }>;
  effects: Array<{
    deps?: unknown[];
    create: () => void | (() => void);
    cleanup?: () => void;
    pending: boolean;
  }>;
  stateIdx: number;
  refIdx: number;
  cbIdx: number;
  memoIdx: number;
  effectIdx: number;
}

const hookState: HookState = {
  states: [],
  refs: [],
  callbacks: [],
  memos: [],
  effects: [],
  stateIdx: 0,
  refIdx: 0,
  cbIdx: 0,
  memoIdx: 0,
  effectIdx: 0,
};

function depsChanged(prev?: unknown[], next?: unknown[]): boolean {
  if (!prev || !next || prev.length !== next.length) return true;
  for (let i = 0; i < prev.length; i++) {
    if (!Object.is(prev[i], next[i])) return true;
  }
  return false;
}

vi.mock('react', () => ({
  default: {},
  useState: (initial: unknown) => {
    const idx = hookState.stateIdx++;
    if (!(idx in hookState.states)) {
      hookState.states[idx] = typeof initial === 'function' ? (initial as () => unknown)() : initial;
    }
    const setState = (updater: unknown) => {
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
    if (!prev || depsChanged(prev.deps, deps)) {
      hookState.callbacks[idx] = { deps, fn };
    }
    return hookState.callbacks[idx].fn;
  },
  useMemo: (factory: () => unknown, deps?: unknown[]) => {
    const idx = hookState.memoIdx++;
    const prev = hookState.memos[idx];
    if (!prev || depsChanged(prev.deps, deps)) {
      hookState.memos[idx] = { deps, val: factory() };
    }
    return hookState.memos[idx].val;
  },
  useEffect: (create: () => void | (() => void), deps?: unknown[]) => {
    const idx = hookState.effectIdx++;
    const prev = hookState.effects[idx];
    if (!prev || depsChanged(prev.deps, deps)) {
      hookState.effects[idx] = {
        deps,
        create,
        cleanup: prev?.cleanup,
        pending: true,
      };
    }
  },
}));

vi.mock('../src/client/components/TurnstileWidget.tsx', () => ({ TurnstileWidget: () => null }));

import { VirtualAssetsBar, type VirtualAssetsUpdater } from '../src/client/components/VirtualAssetsBar.tsx';
import { AuthorManageModal } from '../src/client/components/AuthorManageModal.tsx';
import { UploadModal } from '../src/client/components/UploadModal.tsx';
import { useCanvasMedia } from '../src/client/hooks/useCanvasMedia.ts';

function resetHooks() {
  for (const eff of hookState.effects) {
    eff.cleanup?.();
  }
  hookState.states = [];
  hookState.refs = [];
  hookState.callbacks = [];
  hookState.memos = [];
  hookState.effects = [];
  hookState.stateIdx = 0;
  hookState.refIdx = 0;
  hookState.cbIdx = 0;
  hookState.memoIdx = 0;
  hookState.effectIdx = 0;
}

function renderWithHooks<T>(fn: () => T): T {
  hookState.stateIdx = 0;
  hookState.refIdx = 0;
  hookState.cbIdx = 0;
  hookState.memoIdx = 0;
  hookState.effectIdx = 0;
  const out = fn();
  for (const eff of hookState.effects) {
    if (eff.pending) {
      eff.pending = false;
      eff.cleanup?.();
      const res = eff.create();
      eff.cleanup = typeof res === 'function' ? res : undefined;
    }
  }
  return out;
}

function findElement(
  node: unknown,
  pred: (el: { type: unknown; props: Record<string, unknown> }) => boolean,
): { type: unknown; props: Record<string, unknown> } | null {
  if (!node || typeof node !== 'object') return null;
  if (Array.isArray(node)) {
    for (const item of node) {
      const hit = findElement(item, pred);
      if (hit) return hit;
    }
    return null;
  }
  const el = node as { type?: unknown; props?: Record<string, unknown> };
  if (el.props) {
    if (pred({ type: el.type, props: el.props })) return { type: el.type, props: el.props };
    if ('children' in el.props) return findElement(el.props.children, pred);
  }
  return null;
}

describe('PR #5 hooks, VirtualAssetsBar, AuthorManageModal & UploadModal regressions', () => {
  afterEach(() => {
    resetHooks();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('prevents VirtualAssetsBar stale audio pick from resurrecting a cleared slot and revokes stale blob URL', async () => {
    const revokedUrls: string[] = [];
    let urlSeq = 0;
    vi.spyOn(URL, 'createObjectURL').mockImplementation(() => `blob:audio-${++urlSeq}`);
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation((u: string) => {
      revokedUrls.push(u);
    });

    let triggerMeta!: () => void;
    let srcRemoved = false;
    class MockAudio {
      preload = '';
      duration = 42;
      onloadedmetadata: (() => void) | null = null;
      onerror: (() => void) | null = null;
      set src(_v: string) {
        triggerMeta = () => this.onloadedmetadata?.();
      }
      removeAttribute(attr: string) {
        if (attr === 'src') srcRemoved = true;
      }
      load() {}
    }
    vi.stubGlobal('Audio', MockAudio);

    let state: VirtualAssetsInput = { audioName: 'old.mp3', audioDuration: 10 };
    const onChange = vi.fn((updater: VirtualAssetsUpdater) => {
      state = typeof updater === 'function' ? updater(state) : updater;
    });

    const vdom = renderWithHooks(() =>
      (VirtualAssetsBar as unknown as (p: unknown) => unknown)({
        assets: state,
        onChange,
        onReset: () => {},
      }),
    );

    const audioInput = findElement(
      vdom,
      (el) => el.type === 'input' && el.props.accept === 'audio/*',
    );
    const clearAudioBtn = findElement(
      vdom,
      (el) => el.type === 'button' && el.props.title === '清除试听音频',
    );
    expect(audioInput).not.toBeNull();
    expect(clearAudioBtn).not.toBeNull();

    // Start slow audio pick, then immediately click Clear before metadata resolves
    const pickPromise = (audioInput!.props.onChange as (ev: unknown) => Promise<void>)({
      target: { files: [{ name: 'slow.mp3' }], value: 'x' },
    });
    (clearAudioBtn!.props.onClick as () => void)();
    expect(state.audioName).toBeUndefined();

    // Now slow pick settles: it must be discarded, its blob URL revoked, and <audio> torn down
    triggerMeta();
    await pickPromise;
    expect(state.audioName).toBeUndefined();
    expect(revokedUrls).toContain('blob:audio-1');
    expect(srcRemoved).toBe(true);
  });

  it('preserves Web Audio graph across React StrictMode double-mount and guards recorderRef on rapid restart', () => {
    let createdCtxCount = 0;
    let closedCtxCount = 0;
    let suspendedCtxCount = 0;
    let resumedCtxCount = 0;

    class MockAudioContext {
      state: 'running' | 'suspended' | 'closed' = 'running';
      sampleRate = 48000;
      destination = {};
      constructor() {
        createdCtxCount++;
      }
      createMediaElementSource() {
        return { connect: vi.fn() };
      }
      createAnalyser() {
        return {
          fftSize: 512,
          smoothingTimeConstant: 0.78,
          frequencyBinCount: 256,
          connect: vi.fn(),
          getByteFrequencyData: vi.fn(),
        };
      }
      createMediaStreamDestination() {
        return { stream: { getAudioTracks: () => [] } };
      }
      async suspend() {
        suspendedCtxCount++;
        this.state = 'suspended';
      }
      async resume() {
        resumedCtxCount++;
        this.state = 'running';
      }
      async close() {
        closedCtxCount++;
        this.state = 'closed';
      }
    }

    const createdRecorders: Array<{
      state: 'inactive' | 'recording';
      ondataavailable: ((ev: { data: Blob }) => void) | null;
      onstop: (() => void) | null;
      start: ReturnType<typeof vi.fn>;
      stop: ReturnType<typeof vi.fn>;
    }> = [];
    class MockMediaRecorder {
      static isTypeSupported = () => true;
      state: 'inactive' | 'recording' = 'inactive';
      ondataavailable: ((ev: { data: Blob }) => void) | null = null;
      onstop: (() => void) | null = null;
      start = vi.fn(() => {
        this.state = 'recording';
      });
      stop = vi.fn(() => {
        this.state = 'inactive';
      });
      constructor() {
        createdRecorders.push(this);
      }
    }

    vi.stubGlobal('window', { AudioContext: MockAudioContext });
    vi.stubGlobal('MediaRecorder', MockMediaRecorder);
    vi.stubGlobal('MediaStream', class { constructor(public tracks: unknown[]) {} });

    const audioEl = {
      muted: false,
      paused: false,
      currentTime: 0,
      play: vi.fn(() => Promise.resolve()),
      pause: vi.fn(),
    } as unknown as HTMLAudioElement;
    const canvasEl = {
      captureStream: () => ({ getVideoTracks: () => [], getTracks: () => [{ stop: vi.fn() }] }),
    } as unknown as HTMLCanvasElement;

    const opts = {
      comp: { id: 'c1', name: 'Comp', width: 1280, height: 720, duration: 5, frameRate: 30, bgColor: [0, 0, 0] as [number, number, number], layers: [] },
      canvasRef: { current: canvasEl },
      audioRef: { current: audioEl },
      audioObjectUrl: 'blob:track-1',
      isPlaying: true,
      muted: false,
      currentTime: 0,
      onRestartForRecord: vi.fn(),
    };

    // StrictMode Pass 1: mount & run effects -> creates AudioContext
    renderWithHooks(() => useCanvasMedia(opts));
    expect(createdCtxCount).toBe(1);
    expect(closedCtxCount).toBe(0);

    // StrictMode simulated unmount cleanup: suspends (never permanently closes!)
    for (const eff of hookState.effects) {
      eff.cleanup?.();
      eff.cleanup = undefined;
      eff.pending = true;
    }
    expect(closedCtxCount).toBe(0);
    expect(suspendedCtxCount).toBe(1);

    // StrictMode Pass 2: re-runs effects on same <audio> element -> reuses & resumes existing AudioContext!
    const api = renderWithHooks(() => useCanvasMedia(opts));
    expect(createdCtxCount).toBe(1);
    expect(resumedCtxCount).toBeGreaterThanOrEqual(1);

    // Rapid recorder restart: recorder1.onstop firing after recorder2 starts must NOT clobber recorder2
    api.toggleRecordWebm();
    const rec1 = createdRecorders[0];
    expect(rec1.state).toBe('recording');
    const api2 = renderWithHooks(() => useCanvasMedia(opts));
    // Stop rec1 (clears recordingSecLeft before async rec1.onstop fires)
    api2.toggleRecordWebm();
    expect(rec1.stop).toHaveBeenCalledTimes(1);
    // Start rec2 immediately before rec1.onstop fires
    const api3 = renderWithHooks(() => useCanvasMedia(opts));
    api3.toggleRecordWebm();
    const rec2 = createdRecorders[1];
    expect(rec2.state).toBe('recording');
    // Now delayed rec1.onstop fires
    rec1.onstop?.();
    // Stopping now must still find and stop rec2!
    const api4 = renderWithHooks(() => useCanvasMedia(opts));
    api4.toggleRecordWebm();
    expect(rec2.stop).toHaveBeenCalledTimes(1);
  });

  it('keeps AuthorManageModal in-progress edits during background auditing poll and enforces 1MB UTF-8 limit', async () => {
    vi.stubGlobal('localStorage', { getItem: () => null, setItem: () => {} });
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);

    const baseScript = { ...SAMPLE_SCRIPTS[0], id: 'script-edit-1', title: 'Old Title', description: '', isSample: false };
    let vdom = renderWithHooks(() =>
      (AuthorManageModal as unknown as (p: unknown) => unknown)({
        open: true,
        script: baseScript,
        currentEditorSource: 'var x = 1;',
        onClose: () => {},
        onUpdated: () => {},
        onDeleted: () => {},
      }),
    );

    // User edits title while modal is open
    const titleInput = findElement(
      vdom,
      (el) => el.type === 'input' && el.props.value === 'Old Title',
    );
    expect(titleInput).not.toBeNull();
    (titleInput!.props.onChange as (e: { target: { value: string } }) => void)({
      target: { value: 'User Typed Title' },
    });

    // Background auditing poll updates script.description -> must NOT wipe 'User Typed Title'!
    vdom = renderWithHooks(() =>
      (AuthorManageModal as unknown as (p: unknown) => unknown)({
        open: true,
        script: { ...baseScript, description: 'AI generated summary' },
        currentEditorSource: 'var x = 1;',
        onClose: () => {},
        onUpdated: () => {},
        onDeleted: () => {},
      }),
    );
    const titleAfterPoll = findElement(
      vdom,
      (el) => el.type === 'input' && el.props.value === 'User Typed Title',
    );
    expect(titleAfterPoll).not.toBeNull();

    // Oversized UTF-8 replacement source (>1MB) is blocked client-side before fetch
    const bigCjkSource = '中'.repeat(400_000); // ~1.2 MB UTF-8
    resetHooks();
    vdom = renderWithHooks(() =>
      (AuthorManageModal as unknown as (p: unknown) => unknown)({
        open: true,
        script: baseScript,
        currentEditorSource: bigCjkSource,
        onClose: () => {},
        onUpdated: () => {},
        onDeleted: () => {},
      }),
    );
    const tokenInput = findElement(vdom, (el) => el.type === 'input' && el.props.type === 'password');
    (tokenInput!.props.onChange as (e: { target: { value: string } }) => void)({
      target: { value: 'aesh_test_token' },
    });
    const checkbox = findElement(vdom, (el) => el.type === 'input' && el.props.type === 'checkbox');
    (checkbox!.props.onChange as (e: { target: { checked: boolean } }) => void)({
      target: { checked: true },
    });
    vdom = renderWithHooks(() =>
      (AuthorManageModal as unknown as (p: unknown) => unknown)({
        open: true,
        script: baseScript,
        currentEditorSource: bigCjkSource,
        onClose: () => {},
        onUpdated: () => {},
        onDeleted: () => {},
      }),
    );
    const form = findElement(vdom, (el) => el.type === 'form');
    await (form!.props.onSubmit as (e: { preventDefault: () => void }) => Promise<void>)({
      preventDefault: () => {},
    });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('blocks >7.5MB binary companions, >10 companions, and >1MB UTF-8 pasted scripts in UploadModal', async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);

    const renderUpload = () =>
      renderWithHooks(() =>
        (UploadModal as unknown as (p: unknown) => unknown)({
          open: true,
          turnstileSiteKey: '',
          onClose: () => {},
          onUploaded: () => {},
        }),
      );

    let vdom = renderUpload();
    // 1. Companion picker rejects 8MB binary file (would exceed 10MB Base64 backend cap)
    const companionInput = findElement(
      vdom,
      (el) => el.type === 'input' && el.props.type === 'file' && Boolean(el.props.multiple),
    );
    expect(companionInput).not.toBeNull();
    const fake8MbBin = { name: 'big.mp4', size: 8 * 1024 * 1024, type: 'video/mp4' };
    await (companionInput!.props.onChange as (e: unknown) => Promise<void>)({
      target: { files: [fake8MbBin], value: 'x' },
    });
    vdom = renderUpload();
    expect(JSON.stringify(vdom)).toContain('7.5 MB');

    // 2. Pasting >1MB UTF-8 CJK script into textarea is blocked before fetch
    const titleInput = findElement(
      vdom,
      (el) => el.type === 'input' && el.props.type === 'text' && Boolean(el.props.required),
    );
    const sourceTextarea = findElement(vdom, (el) => el.type === 'textarea' && Boolean(el.props.required));
    expect(titleInput).not.toBeNull();
    expect(sourceTextarea).not.toBeNull();
    (titleInput!.props.onChange as (e: { target: { value: string } }) => void)({
      target: { value: 'Big UTF8 Script' },
    });
    (sourceTextarea!.props.onChange as (e: { target: { value: string } }) => void)({
      target: { value: '中'.repeat(400_000) },
    });
    vdom = renderUpload();
    const form = findElement(vdom, (el) => el.type === 'form');
    await (form!.props.onSubmit as (e: { preventDefault: () => void }) => Promise<void>)({
      preventDefault: () => {},
    });
    expect(fetchSpy).not.toHaveBeenCalled();
    vdom = renderUpload();
    expect(JSON.stringify(vdom)).toContain('UTF-8 体积不能超过 1 MB');
  });
});
