import { afterEach, describe, expect, it, vi } from 'vitest';
import { SAMPLE_SCRIPTS } from '../src/shared/sample-scripts.ts';
import type { CompIR, SandboxSnapshot, ScriptDetail, VfxBlendHint, VfxClipRecord } from '../src/shared/types.ts';
import { VFX_BLEND_META } from '../src/shared/vfx-utils.ts';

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

function createHookState(): HookState {
  return {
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
}

let activeHooks: HookState = createHookState();

function depsChanged(prev?: unknown[], next?: unknown[]): boolean {
  if (!prev || !next || prev.length !== next.length) return true;
  for (let i = 0; i < prev.length; i++) {
    if (!Object.is(prev[i], next[i])) return true;
  }
  return false;
}

interface MockVNode {
  type: unknown;
  props: Record<string, unknown>;
  key?: unknown;
}

const Fragment = Symbol('Fragment');

vi.mock('react', () => ({
  default: {},
  useState: (initial: unknown) => {
    const state = activeHooks;
    const idx = state.stateIdx++;
    if (!(idx in state.states)) {
      state.states[idx] = typeof initial === 'function' ? (initial as () => unknown)() : initial;
    }
    const setState = (updater: unknown) => {
      state.states[idx] =
        typeof updater === 'function'
          ? (updater as (prev: unknown) => unknown)(state.states[idx])
          : updater;
    };
    return [state.states[idx], setState];
  },
  useRef: (initial: unknown) => {
    const state = activeHooks;
    const idx = state.refIdx++;
    if (!(idx in state.refs)) {
      state.refs[idx] = { current: initial };
    }
    return state.refs[idx];
  },
  useCallback: (fn: unknown, deps?: unknown[]) => {
    const state = activeHooks;
    const idx = state.cbIdx++;
    const prev = state.callbacks[idx];
    if (!prev || depsChanged(prev.deps, deps)) {
      state.callbacks[idx] = { deps, fn };
    }
    return state.callbacks[idx].fn;
  },
  useMemo: (factory: () => unknown, deps?: unknown[]) => {
    const state = activeHooks;
    const idx = state.memoIdx++;
    const prev = state.memos[idx];
    if (!prev || depsChanged(prev.deps, deps)) {
      state.memos[idx] = { deps, val: factory() };
    }
    return state.memos[idx].val;
  },
  useEffect: (create: () => void | (() => void), deps?: unknown[]) => {
    const state = activeHooks;
    const idx = state.effectIdx++;
    const prev = state.effects[idx];
    if (!prev || depsChanged(prev.deps, deps)) {
      state.effects[idx] = {
        deps,
        create,
        cleanup: prev?.cleanup,
        pending: true,
      };
    }
  },
}));

vi.mock('react/jsx-runtime', () => ({
  Fragment,
  jsx: (type: unknown, props: Record<string, unknown>, key?: unknown) => ({ type, props, key }),
  jsxs: (type: unknown, props: Record<string, unknown>, key?: unknown) => ({ type, props, key }),
}));

// ---- CodeMirror fake for CodeEditor tests ----
interface FakeUpdate {
  docChanged: boolean;
  state: { doc: { toString: () => string; lines: number; line: (n: number) => { from: number; to: number } } };
}
type UpdateListenerFn = (update: FakeUpdate) => void;

const cmHarness = {
  lastView: null as {
    state: FakeUpdate['state'];
    dispatch: (tr: { changes?: { from: number; to: number; insert: string } }) => void;
    focus: ReturnType<typeof vi.fn>;
    destroy: ReturnType<typeof vi.fn>;
  } | null,
};

vi.mock('codemirror', () => ({ basicSetup: [] }));
vi.mock('@codemirror/lang-javascript', () => ({ javascript: () => [] }));
vi.mock('@codemirror/theme-one-dark', () => ({ oneDark: [] }));

vi.mock('@codemirror/state', () => {
  class FakeCompartment {
    of(ext: unknown) {
      return ext;
    }
    reconfigure(ext: unknown) {
      return ext;
    }
  }
  return {
    Compartment: FakeCompartment,
    RangeSetBuilder: class {
      add() {}
      finish() {
        return {};
      }
    },
    StateEffect: {
      define: () => {
        const def = {
          of: (value: unknown) => ({ value, is: (other: unknown) => other === def }),
        };
        return def;
      },
    },
    StateField: {
      define: () => ({}),
    },
    EditorState: {
      readOnly: { of: () => ({}) },
      create: ({ doc, extensions }: { doc: string; extensions: unknown[] }) => {
        const listeners: UpdateListenerFn[] = [];
        for (const ext of extensions) {
          if (ext && typeof ext === 'object' && '__updateListener' in ext) {
            listeners.push((ext as { __updateListener: UpdateListenerFn }).__updateListener);
          }
        }
        return { initialDoc: doc, listeners };
      },
    },
  };
});

vi.mock('@codemirror/view', () => {
  class FakeEditorView {
    private docText: string;
    private listeners: UpdateListenerFn[];
    state: FakeUpdate['state'];
    focus = vi.fn();
    destroy = vi.fn();

    constructor({ state }: { state: { initialDoc: string; listeners: UpdateListenerFn[] } }) {
      this.docText = state.initialDoc;
      this.listeners = state.listeners;
      this.state = this.buildState();
      cmHarness.lastView = this;
    }

    private buildState(): FakeUpdate['state'] {
      const text = this.docText;
      return {
        doc: {
          toString: () => text,
          lines: text.split('\n').length,
          line: () => ({ from: 0, to: 0 }),
        },
      };
    }

    dispatch(tr: { changes?: { from: number; to: number; insert: string } }) {
      let docChanged = false;
      if (tr.changes) {
        const { from, to, insert } = tr.changes;
        this.docText = this.docText.slice(0, from) + insert + this.docText.slice(to);
        this.state = this.buildState();
        docChanged = true;
      }
      for (const listener of this.listeners) {
        listener({ docChanged, state: this.state });
      }
    }

    static theme = () => [];
    static decorations = { from: () => [] };
    static scrollIntoView = () => ({});
    static updateListener = {
      of: (fn: UpdateListenerFn) => ({ __updateListener: fn }),
    };
  }

  return {
    EditorView: FakeEditorView,
    Decoration: {
      none: { map: () => ({}) },
      line: () => ({}),
    },
  };
});

// ---- Controllable SandboxClient mock for App & EmbedView tests ----
const sandboxControl = {
  runImpl: async (_source: string): Promise<SandboxSnapshot> => ({
    uiRoot: null,
    comps: [],
    activeCompId: null,
    logs: [],
    executionMs: 1,
    isolationMode: 'iframe-worker-csp',
  }),
  uiEventImpl: async (): Promise<SandboxSnapshot> => ({
    uiRoot: null,
    comps: [],
    activeCompId: null,
    logs: [],
    executionMs: 1,
    isolationMode: 'iframe-worker-csp',
  }),
  runCalls: [] as string[],
};

vi.mock('../src/client/sandbox/sandbox-client.ts', () => ({
  AeSandboxClient: vi.fn(function () {
    return {
      run: vi.fn(async (source: string) => {
        sandboxControl.runCalls.push(source);
        return sandboxControl.runImpl(source);
      }),
      sendUiEvent: vi.fn(async () => sandboxControl.uiEventImpl()),
      dispose: vi.fn(),
    };
  }),
}));

// ---- CompViewport renderer & media hook spies ----
const compRendererSpies = vi.hoisted(() => ({
  computeAudioSyncedCompTime: vi.fn((audioTime: number, duration: number) =>
    duration > 0 ? ((audioTime % duration) + duration) % duration : 0,
  ),
  detectSpectrumLayers: vi.fn(() => new Map()),
  formatTimecode: vi.fn((t: number) => `${t.toFixed(2)}s`),
  pauseCachedVideos: vi.fn(),
  releaseMediaCache: vi.fn(),
  renderCompFrame: vi.fn(),
}));

vi.mock('../src/client/renderer/comp-renderer.ts', () => compRendererSpies);

vi.mock('../src/client/hooks/useCanvasMedia.ts', () => ({
  useCanvasMedia: () => ({
    liveFftActive: false,
    recordingSecLeft: null,
    exportNote: null,
    ensureWebAudioGraph: vi.fn(),
    readLiveFreqBins: () => ({ bins: null, sampleRate: 44100 }),
    exportPng: vi.fn(),
    toggleRecordWebm: vi.fn(),
  }),
}));

import { App } from '../src/client/App.tsx';
import { CodeEditor } from '../src/client/components/CodeEditor.tsx';
import { CompViewport } from '../src/client/components/CompViewport.tsx';
import { EmbedView } from '../src/client/components/EmbedView.tsx';
import { FeedbackPanel } from '../src/client/components/FeedbackPanel.tsx';
import { ScriptSidebar } from '../src/client/components/ScriptSidebar.tsx';
import { ScriptUIRenderer } from '../src/client/components/ScriptUIRenderer.tsx';
import { ScriptActionHeader } from '../src/client/components/StudioHeader.tsx';
import { TurnstileWidget } from '../src/client/components/TurnstileWidget.tsx';
import { UploadModal } from '../src/client/components/UploadModal.tsx';
import { VfxGallery } from '../src/client/components/VfxGallery.tsx';

function findVNode(root: unknown, predicate: (node: MockVNode) => boolean): MockVNode | null {
  if (!root || typeof root !== 'object') return null;
  if (Array.isArray(root)) {
    for (const item of root) {
      const hit = findVNode(item, predicate);
      if (hit) return hit;
    }
    return null;
  }
  const node = root as MockVNode;
  if ('type' in node && 'props' in node) {
    if (predicate(node)) return node;
    if (node.props && 'children' in node.props) {
      return findVNode(node.props.children, predicate);
    }
  }
  return null;
}

function walkVNodes(root: unknown, visitor: (node: MockVNode) => void): void {
  if (!root || typeof root !== 'object') return;
  if (Array.isArray(root)) {
    for (const item of root) walkVNodes(item, visitor);
    return;
  }
  const node = root as MockVNode;
  if ('type' in node && 'props' in node) {
    visitor(node);
    if (node.props && 'children' in node.props) {
      walkVNodes(node.props.children, visitor);
    }
  }
}

function createHarness<P>(
  Component: React.FC<P>,
  attachRefs?: (node: MockVNode) => void,
) {
  const state = createHookState();
  const render = (props: P): unknown => {
    activeHooks = state;
    state.stateIdx = 0;
    state.refIdx = 0;
    state.cbIdx = 0;
    state.memoIdx = 0;
    state.effectIdx = 0;
    const tree = Component(props);
    if (attachRefs) {
      walkVNodes(tree, attachRefs);
    }
    for (const eff of state.effects) {
      if (eff.pending) {
        eff.pending = false;
        eff.cleanup?.();
        const nextCleanup = eff.create();
        eff.cleanup = typeof nextCleanup === 'function' ? nextCleanup : undefined;
      }
    }
    return tree;
  };
  const unmount = (): void => {
    activeHooks = state;
    for (const eff of state.effects) {
      eff.cleanup?.();
      eff.cleanup = undefined;
    }
  };
  return { render, unmount };
}

async function flushMicrotasks(): Promise<void> {
  for (let i = 0; i < 60; i++) {
    await Promise.resolve();
  }
}

function makeComp(id: string, width = 1920, height = 1080, duration = 5): CompIR {
  return {
    id,
    name: `Comp ${id}`,
    width,
    height,
    duration,
    frameRate: 30,
    bgColor: [0, 0, 0],
    layers: [],
  };
}

function makeSnapshot(compId: string, extra?: Partial<SandboxSnapshot>): SandboxSnapshot {
  return {
    uiRoot: null,
    comps: [makeComp(compId)],
    activeCompId: compId,
    logs: [{ level: 'info', message: `ran ${compId}`, timestamp: 1 }],
    executionMs: 12,
    isolationMode: 'iframe-worker-csp',
    ...extra,
  };
}

afterEach(() => {
  vi.clearAllMocks();
  vi.unstubAllGlobals();
  cmHarness.lastView = null;
  sandboxControl.runCalls = [];
  sandboxControl.runImpl = async () => makeSnapshot('default');
  sandboxControl.uiEventImpl = async () => makeSnapshot('ui-event');
});

describe('P1 #12 — CodeEditor programmatic sync & App dirty/key behavior', () => {
  it('does NOT fire onChange on external value sync, but DOES fire on user edits', () => {
    const onChange = vi.fn();
    const fakeDiv = {} as HTMLDivElement;
    const h = createHarness(CodeEditor, (node) => {
      if (node.type === 'div' && node.props.ref) {
        (node.props.ref as { current: unknown }).current = fakeDiv;
      }
    });

    h.render({ value: 'var a = 1;', onChange });
    expect(cmHarness.lastView).not.toBeNull();
    expect(onChange).not.toHaveBeenCalled();

    // External prop update (e.g. script switch or reset) must NOT invoke onChange
    h.render({ value: 'var b = 2;', onChange });
    expect(cmHarness.lastView!.state.doc.toString()).toBe('var b = 2;');
    expect(onChange).not.toHaveBeenCalled();

    // User-driven CodeMirror transaction MUST invoke onChange
    cmHarness.lastView!.dispatch({
      changes: { from: 0, to: 10, insert: 'var userEdit = 3;' },
    });
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(onChange).toHaveBeenCalledWith('var userEdit = 3;');

    h.unmount();
  });

  it('passes activeScript.id:activeCodeFile key to CodeEditor and computes isDirty from source equality', async () => {
    vi.stubGlobal('window', {
      location: { pathname: '/', origin: 'https://ae.example.com' },
      history: { pushState: vi.fn() },
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });
    vi.stubGlobal('localStorage', { getItem: () => null, setItem: vi.fn() });
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(JSON.stringify({ scripts: [] }), { status: 200 })),
    );

    const h = createHarness(App);
    let tree = h.render({});
    await flushMicrotasks();
    tree = h.render({});

    const sample0 = SAMPLE_SCRIPTS[0];
    const editorNode = findVNode(tree, (n) => n.type === CodeEditor);
    expect(editorNode).not.toBeNull();
    expect(editorNode!.key).toBe(`${sample0.id}:${sample0.filename}`);

    // Modifying source sets isDirty=true (asterisk on code tab)
    const onChange = editorNode!.props.onChange as (next: string) => void;
    onChange(`${sample0.source}\n// edit`);
    tree = h.render({});
    const codeTabDirty = findVNode(
      tree,
      (n) => n.type === 'button' && JSON.stringify(n.props.children).includes(' *'),
    );
    expect(codeTabDirty).not.toBeNull();

    // Reverting back to exact activeScript.source clears isDirty=false
    const editorNode2 = findVNode(tree, (n) => n.type === CodeEditor);
    (editorNode2!.props.onChange as (next: string) => void)(sample0.source);
    tree = h.render({});
    const codeTabClean = findVNode(
      tree,
      (n) => n.type === 'button' && JSON.stringify(n.props.children).includes(' *'),
    );
    expect(codeTabClean).toBeNull();

    h.unmount();
  });
});

describe('P1 #13 — App & EmbedView async fetch races and cancelled sandbox snapshots', () => {
  it('ignores cancelled: true snapshots and stale run completions in App', async () => {
    let resolveRun2!: (s: SandboxSnapshot) => void;
    let resolveRun3!: (s: SandboxSnapshot) => void;
    let callNum = 0;

    sandboxControl.runImpl = async () => {
      callNum++;
      if (callNum === 1) return makeSnapshot('comp-initial');
      if (callNum === 2) {
        return new Promise<SandboxSnapshot>((r) => {
          resolveRun2 = r;
        });
      }
      return new Promise<SandboxSnapshot>((r) => {
        resolveRun3 = r;
      });
    };

    vi.stubGlobal('window', {
      location: { pathname: '/', origin: 'https://ae.example.com' },
      history: { pushState: vi.fn() },
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });
    vi.stubGlobal('localStorage', { getItem: () => null, setItem: vi.fn() });
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(JSON.stringify({ scripts: [] }), { status: 200 })),
    );

    const h = createHarness(App);
    let tree = h.render({});
    await flushMicrotasks();
    tree = h.render({});

    const vp1 = findVNode(tree, (n) => n.type === CompViewport);
    expect(vp1?.props.activeCompId).toBe('comp-initial');

    // Start run #2, then supersede with run #3 before #2 resolves
    const actionHeader = findVNode(tree, (n) => n.type === ScriptActionHeader);
    (actionHeader!.props.onRunSandbox as () => void)();
    tree = h.render({});
    expect(findVNode(tree, (n) => n.type === ScriptActionHeader)?.props.running).toBe(true);

    (findVNode(tree, (n) => n.type === ScriptActionHeader)!.props.onRunSandbox as () => void)();
    tree = h.render({});

    // Run #2 returns a non-cancelled stale snapshot — MUST be ignored solely by the sequence guard
    // and must NOT clear running or overwrite the active snapshot
    resolveRun2({
      ...makeSnapshot('comp-stale'),
      comps: [{ ...makeComp('comp-stale'), name: 'Stale Comp' }],
      cancelled: false,
    });
    await flushMicrotasks();
    tree = h.render({});
    const vpAfterStale = findVNode(tree, (n) => n.type === CompViewport);
    expect(vpAfterStale).not.toBeNull();
    expect(vpAfterStale!.props.activeCompId).toBe('comp-initial');
    expect((vpAfterStale!.props.comps as CompIR[])[0]?.name).not.toBe('Stale Comp');
    expect(findVNode(tree, (n) => n.type === ScriptActionHeader)?.props.running).toBe(true);

    // Even if the latest run #3 itself returns cancelled: true, snapshot stays intact and running clears
    resolveRun3({
      uiRoot: null,
      comps: [],
      activeCompId: null,
      logs: [],
      executionMs: 0,
      isolationMode: 'iframe-worker-csp',
      cancelled: true,
    });
    await flushMicrotasks();
    tree = h.render({});
    expect(findVNode(tree, (n) => n.type === CompViewport)?.props.activeCompId).toBe('comp-initial');
    expect(findVNode(tree, (n) => n.type === ScriptActionHeader)?.props.running).toBe(false);

    h.unmount();
  });

  it('aborts in-flight loadScriptById requests, ignores stale responses, and surfaces 404 errors cleanly', async () => {
    const slowScript: ScriptDetail = {
      ...SAMPLE_SCRIPTS[0],
      id: 'remote-slow',
      title: 'Slow Script',
      filename: 'slow.jsx',
      source: 'var slow = true;',
      isSample: false,
      files: [],
    };
    const fastScript: ScriptDetail = {
      ...SAMPLE_SCRIPTS[1],
      id: 'remote-fast',
      title: 'Fast Script',
      filename: 'fast.jsx',
      source: 'var fast = true;',
      isSample: false,
      files: [],
    };

    let resolveSlow!: (res: Response) => void;
    let slowSignal: AbortSignal | undefined;

    vi.stubGlobal('window', {
      location: { pathname: '/', origin: 'https://ae.example.com' },
      history: { pushState: vi.fn() },
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });
    vi.stubGlobal('localStorage', { getItem: () => null, setItem: vi.fn() });
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url === '/api/scripts/remote-slow') {
          slowSignal = init?.signal ?? undefined;
          return new Promise<Response>((r) => {
            resolveSlow = r;
          });
        }
        if (url === '/api/scripts/remote-fast') {
          return new Response(JSON.stringify({ script: fastScript }), { status: 200 });
        }
        if (url === '/api/scripts/remote-404') {
          return new Response(JSON.stringify({ error: 'not found' }), { status: 404 });
        }
        return new Response(JSON.stringify({ scripts: [slowScript, fastScript] }), { status: 200 });
      }),
    );

    const h = createHarness(App);
    let tree = h.render({});
    await flushMicrotasks();
    tree = h.render({});

    const sidebar = findVNode(tree, (n) => n.type === ScriptSidebar);
    (sidebar!.props.onSelect as (id: string) => void)('remote-slow');
    tree = h.render({});
    expect(slowSignal).toBeDefined();
    expect(slowSignal!.aborted).toBe(false);

    // Switch immediately to remote-fast -> slow request's AbortSignal must be aborted
    (findVNode(tree, (n) => n.type === ScriptSidebar)!.props.onSelect as (id: string) => void)(
      'remote-fast',
    );
    expect(slowSignal!.aborted).toBe(true);
    await flushMicrotasks();
    tree = h.render({});
    expect(findVNode(tree, (n) => n.type === CodeEditor)?.props.value).toBe('var fast = true;');

    // Late resolution of remote-slow MUST be ignored
    resolveSlow(new Response(JSON.stringify({ script: slowScript }), { status: 200 }));
    await flushMicrotasks();
    tree = h.render({});
    expect(findVNode(tree, (n) => n.type === CodeEditor)?.props.value).toBe('var fast = true;');
    expect(findVNode(tree, (n) => n.type === ScriptSidebar)?.props.selectedId).toBe('remote-fast');

    // Selecting a 404 script surfaces an error notice and restores selectedId to active script
    (findVNode(tree, (n) => n.type === ScriptSidebar)!.props.onSelect as (id: string) => void)(
      'remote-404',
    );
    await flushMicrotasks();
    tree = h.render({});
    expect(findVNode(tree, (n) => n.type === ScriptSidebar)?.props.selectedId).toBe('remote-fast');
    const errorSpan = findVNode(
      tree,
      (n) => n.type === 'span' && typeof n.props.children === 'string' && n.props.children.includes('不存在或已被下架'),
    );
    expect(errorSpan).not.toBeNull();

    h.unmount();
  });

  it('EmbedView ignores cancelled snapshots and aborts stale fetch on scriptId change', async () => {
    let firstSignal: AbortSignal | undefined;
    let resolveFirst!: (res: Response) => void;
    const remoteScript: ScriptDetail = {
      ...SAMPLE_SCRIPTS[0],
      id: 'embed-second',
      title: 'Embed Second',
      filename: 'second.jsx',
      source: 'var s = 2;',
      isSample: false,
      files: [],
    };

    sandboxControl.runImpl = async () => ({
      ...makeSnapshot('comp-embed-visible'),
      uiRoot: {
        id: 'win-1',
        type: 'window',
        text: 'Embed UI',
        orientation: 'column',
        children: [{ id: 'btn-1', type: 'button', text: 'Run' }],
      },
      comps: [{ ...makeComp('comp-embed-visible'), name: 'Visible Embed Comp' }],
    });
    sandboxControl.uiEventImpl = async () => ({
      uiRoot: null,
      comps: [],
      activeCompId: null,
      logs: [],
      executionMs: 0,
      isolationMode: 'iframe-worker-csp',
      cancelled: true,
    });

    vi.stubGlobal('window', { location: { search: '' } });
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url === '/api/scripts/embed-first') {
          firstSignal = init?.signal ?? undefined;
          return new Promise<Response>((r) => {
            resolveFirst = r;
          });
        }
        return new Response(JSON.stringify({ script: remoteScript }), { status: 200 });
      }),
    );

    const h = createHarness(EmbedView);
    h.render({ scriptId: 'embed-first' });
    expect(firstSignal?.aborted).toBe(false);

    h.render({ scriptId: 'embed-second' });
    expect(firstSignal?.aborted).toBe(true);
    await flushMicrotasks();
    let tree = h.render({ scriptId: 'embed-second' });

    // Initial visible snapshot must render CompViewport with 'Visible Embed Comp'
    const vpBefore = findVNode(tree, (n) => n.type === CompViewport);
    expect(vpBefore).not.toBeNull();
    expect((vpBefore!.props.comps as CompIR[]).map((c) => c.name)).toEqual(['Visible Embed Comp']);

    // Trigger a UI event whose sandbox result is cancelled: true — must NOT blank the visible comp
    const uiRenderer = findVNode(tree, (n) => n.type === ScriptUIRenderer);
    expect(uiRenderer).not.toBeNull();
    await (uiRenderer!.props.onEvent as (ev: { nodeId: string; event: 'click' }) => Promise<void>)({
      nodeId: 'btn-1',
      event: 'click',
    });
    await flushMicrotasks();
    tree = h.render({ scriptId: 'embed-second' });

    const vpAfter = findVNode(tree, (n) => n.type === CompViewport);
    expect(vpAfter).not.toBeNull();
    expect((vpAfter!.props.comps as CompIR[]).map((c) => c.name)).toEqual(['Visible Embed Comp']);

    resolveFirst(new Response(JSON.stringify({ script: remoteScript }), { status: 200 }));
    await flushMicrotasks();
    h.unmount();
  });
});

describe('P1 #14 — CompViewport audio sync, canvas guard & media cache lifecycle', () => {
  it('uses computeAudioSyncedCompTime, avoids redundant canvas resize, and pauses/releases media cache', () => {
    let widthVal = 0;
    let heightVal = 0;
    let widthSets = 0;
    let heightSets = 0;

    const fakeCanvas = {
      get width() {
        return widthVal;
      },
      set width(v: number) {
        widthSets++;
        widthVal = v;
      },
      get height() {
        return heightVal;
      },
      set height(v: number) {
        heightSets++;
        heightVal = v;
      },
      getContext: vi.fn(() => ({})),
    };

    const fakeAudio = {
      currentTime: 7.25,
      paused: false,
      pause: vi.fn(),
    };

    let rafCb: ((ts: number) => void) | null = null;
    vi.stubGlobal('requestAnimationFrame', vi.fn((cb: (ts: number) => void) => {
      rafCb = cb;
      return 1;
    }));
    vi.stubGlobal('cancelAnimationFrame', vi.fn());
    vi.stubGlobal('performance', { now: () => 100 });

    const h = createHarness(CompViewport, (node) => {
      if (node.type === 'canvas' && node.props.ref) {
        (node.props.ref as { current: unknown }).current = fakeCanvas;
      }
      if (node.type === 'audio' && node.props.ref) {
        (node.props.ref as { current: unknown }).current = fakeAudio;
      }
    });

    const comp1 = makeComp('c1', 1920, 1080, 5);
    const comp2 = makeComp('c2', 1280, 720, 4);

    let tree = h.render({ comps: [comp1], activeCompId: 'c1', audioObjectUrl: 'blob:demo-audio' });
    expect(widthSets).toBe(1);
    expect(heightSets).toBe(1);
    expect(widthVal).toBe(1920);
    expect(heightVal).toBe(1080);

    // Simulate audio playback advancing past comp duration and trigger one rAF frame
    fakeAudio.currentTime = 7.25;
    expect(rafCb).not.toBeNull();
    rafCb!(133);
    expect(compRendererSpies.computeAudioSyncedCompTime).toHaveBeenCalledWith(7.25, 5);

    // Re-render at new currentTime with identical dimensions -> canvas dimensions NOT reassigned
    tree = h.render({ comps: [comp1], activeCompId: 'c1', audioObjectUrl: 'blob:demo-audio' });
    expect(widthSets).toBe(1);
    expect(heightSets).toBe(1);

    // Pause playback -> calls pauseCachedVideos
    compRendererSpies.pauseCachedVideos.mockClear();
    const pauseBtn = findVNode(tree, (n) => n.type === 'button' && n.props.title === '暂停');
    expect(pauseBtn).not.toBeNull();
    (pauseBtn!.props.onClick as () => void)();
    tree = h.render({ comps: [comp1], activeCompId: 'c1', audioObjectUrl: 'blob:demo-audio' });
    expect(compRendererSpies.pauseCachedVideos).toHaveBeenCalledTimes(1);

    // Switch comp -> pauses cached videos and resizes canvas only when dimensions changed
    compRendererSpies.pauseCachedVideos.mockClear();
    h.render({ comps: [comp2], activeCompId: 'c2', audioObjectUrl: 'blob:demo-audio' });
    expect(compRendererSpies.pauseCachedVideos).toHaveBeenCalledTimes(1);
    expect(widthSets).toBe(2);
    expect(heightSets).toBe(2);
    expect(widthVal).toBe(1280);
    expect(heightVal).toBe(720);

    // Unmount -> calls releaseMediaCache
    expect(compRendererSpies.releaseMediaCache).not.toHaveBeenCalled();
    h.unmount();
    expect(compRendererSpies.releaseMediaCache).toHaveBeenCalledTimes(1);
  });
});

describe('P1 #15 — TurnstileWidget lifecycle cleanup, resetNonce & form post-submit reset', () => {
  function setupFakeTurnstileDom() {
    const listeners = new Map<string, Set<() => void>>();
    const fakeScript = {
      id: '',
      src: '',
      async: false,
      defer: false,
      addEventListener: vi.fn((ev: string, fn: () => void) => {
        if (!listeners.has(ev)) listeners.set(ev, new Set());
        listeners.get(ev)!.add(fn);
      }),
      removeEventListener: vi.fn((ev: string, fn: () => void) => {
        listeners.get(ev)?.delete(fn);
      }),
    };
    let appended: typeof fakeScript | null = null;

    vi.stubGlobal('document', {
      getElementById: vi.fn((id: string) => (appended && appended.id === id ? appended : null)),
      createElement: vi.fn(() => fakeScript),
      head: {
        appendChild: vi.fn((el: typeof fakeScript) => {
          appended = el;
        }),
      },
    });

    const fireLoad = () => {
      for (const fn of [...(listeners.get('load') ?? [])]) fn();
    };

    return { fakeScript, fireLoad };
  }

  it('mounts asynchronously after script load, resets on resetNonce increment, and removes widget on unmount', () => {
    const { fakeScript, fireLoad } = setupFakeTurnstileDom();
    const fakeWin: { turnstile?: { render: ReturnType<typeof vi.fn>; reset: ReturnType<typeof vi.fn>; remove: ReturnType<typeof vi.fn> } } = {};
    vi.stubGlobal('window', fakeWin);

    const onToken = vi.fn();
    const container = {} as HTMLDivElement;
    const h = createHarness(TurnstileWidget, (node) => {
      if (node.type === 'div' && node.props.ref) {
        (node.props.ref as { current: unknown }).current = container;
      }
    });

    h.render({ siteKey: 'test-site-key', onToken, resetNonce: 0 });
    expect(fakeScript.addEventListener).toHaveBeenCalledWith('load', expect.any(Function));

    // Script finishes loading asynchronously
    const renderMock = vi.fn(() => 'widget-123');
    const resetMock = vi.fn();
    const removeMock = vi.fn();
    fakeWin.turnstile = { render: renderMock, reset: resetMock, remove: removeMock };
    fireLoad();

    expect(renderMock).toHaveBeenCalledTimes(1);
    expect(fakeScript.removeEventListener).toHaveBeenCalledWith('load', expect.any(Function));

    // Incrementing resetNonce resets Turnstile and clears token
    h.render({ siteKey: 'test-site-key', onToken, resetNonce: 1 });
    expect(resetMock).toHaveBeenCalledWith('widget-123');
    expect(onToken).toHaveBeenCalledWith('');

    // Unmounting removes the async-mounted widget
    h.unmount();
    expect(removeMock).toHaveBeenCalledWith('widget-123');
  });

  it('cleans up load listener if unmounted before async script load finishes', () => {
    const { fakeScript, fireLoad } = setupFakeTurnstileDom();
    const fakeWin: { turnstile?: { render: ReturnType<typeof vi.fn>; reset: ReturnType<typeof vi.fn>; remove: ReturnType<typeof vi.fn> } } = {};
    vi.stubGlobal('window', fakeWin);

    const container = {} as HTMLDivElement;
    const h = createHarness(TurnstileWidget, (node) => {
      if (node.type === 'div' && node.props.ref) {
        (node.props.ref as { current: unknown }).current = container;
      }
    });

    h.render({ siteKey: 'test-site-key', onToken: vi.fn(), resetNonce: 0 });
    h.unmount();
    expect(fakeScript.removeEventListener).toHaveBeenCalledWith('load', expect.any(Function));

    const renderMock = vi.fn(() => 'widget-late');
    fakeWin.turnstile = { render: renderMock, reset: vi.fn(), remove: vi.fn() };
    fireLoad();
    expect(renderMock).not.toHaveBeenCalled();
  });

  it('FeedbackPanel increments Turnstile resetNonce and clears token after a failed submit', async () => {
    vi.stubGlobal('localStorage', { getItem: () => null, setItem: vi.fn() });
    vi.stubGlobal(
      'fetch',
      vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
        if (init?.method === 'POST') {
          return new Response(JSON.stringify({ error: '服务器校验失败' }), { status: 400 });
        }
        return new Response(
          JSON.stringify({ feedback: [], summary: { total: 0, worksCount: 0, issueCount: 0 } }),
          { status: 200 },
        );
      }),
    );

    const h = createHarness(FeedbackPanel);
    let tree = h.render({ scriptId: 's1', turnstileSiteKey: 'site-k' });
    await flushMicrotasks();
    tree = h.render({ scriptId: 's1', turnstileSiteKey: 'site-k' });

    const textarea = findVNode(tree, (n) => n.type === 'textarea');
    (textarea!.props.onChange as (e: { target: { value: string } }) => void)({
      target: { value: 'AE 2024 works great' },
    });
    const widgetBefore = findVNode(tree, (n) => n.type === TurnstileWidget);
    expect(widgetBefore?.props.resetNonce).toBe(0);
    (widgetBefore!.props.onToken as (t: string) => void)('single-use-token');

    tree = h.render({ scriptId: 's1', turnstileSiteKey: 'site-k' });
    const form = findVNode(tree, (n) => n.type === 'form');
    await (form!.props.onSubmit as (e: { preventDefault: () => void }) => Promise<void>)({
      preventDefault: vi.fn(),
    });
    await flushMicrotasks();
    tree = h.render({ scriptId: 's1', turnstileSiteKey: 'site-k' });

    const widgetAfter = findVNode(tree, (n) => n.type === TurnstileWidget);
    expect(widgetAfter?.props.resetNonce).toBe(1);

    h.unmount();
  });

  it('UploadModal increments Turnstile resetNonce after a failed submit', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(JSON.stringify({ error: '限流拒绝' }), { status: 429 })),
    );

    const h = createHarness(UploadModal);
    const props = { open: true, turnstileSiteKey: 'site-k', onClose: vi.fn(), onUploaded: vi.fn() };
    let tree = h.render(props);

    const titleInput = findVNode(
      tree,
      (n) => n.type === 'input' && n.props.type === 'text' && n.props.required === true,
    );
    const sourceTextarea = findVNode(tree, (n) => n.type === 'textarea');
    const widgetBefore = findVNode(tree, (n) => n.type === TurnstileWidget);
    expect(widgetBefore?.props.resetNonce).toBe(0);

    (titleInput!.props.onChange as (e: { target: { value: string } }) => void)({
      target: { value: 'Demo Script' },
    });
    (sourceTextarea!.props.onChange as (e: { target: { value: string } }) => void)({
      target: { value: 'app.project.items.addComp("A", 1920, 1080, 1, 5, 30);' },
    });
    (widgetBefore!.props.onToken as (t: string) => void)('token-once');

    tree = h.render(props);
    const form = findVNode(tree, (n) => n.type === 'form');
    await (form!.props.onSubmit as (e: { preventDefault: () => void }) => Promise<void>)({
      preventDefault: vi.fn(),
    });
    await flushMicrotasks();
    tree = h.render(props);

    const widgetAfter = findVNode(tree, (n) => n.type === TurnstileWidget);
    expect(widgetAfter?.props.resetNonce).toBe(1);

    h.unmount();
  });
});

describe('P1 #16 — VfxGallery preview modal guards unrecognized blendHint', () => {
  it('renders preview modal with fallback screen_add metadata when blendHint is unrecognized', async () => {
    const unknownBlendClip: VfxClipRecord = {
      id: 'vfx-unknown-1',
      title: 'Mystery Blend Clip',
      description: 'Test description',
      author: 'Tester',
      filename: 'mystery.mp4',
      mimeType: 'video/mp4',
      byteSize: 512000,
      durationSec: 6.5,
      width: 1920,
      height: 1080,
      blendHint: 'unrecognized_mode' as unknown as VfxBlendHint,
      tags: ['星光'],
      hasPoster: false,
      viewsCount: 1,
      downloadsCount: 2,
      likesCount: 3,
      createdAt: '2026-01-01T00:00:00.000Z',
    };

    vi.stubGlobal('localStorage', { getItem: () => '{}', setItem: vi.fn() });
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        new Response(
          JSON.stringify({ clips: [unknownBlendClip], allTags: [{ tag: '星光', count: 1 }] }),
          { status: 200 },
        ),
      ),
    );

    const h = createHarness(VfxGallery);
    let tree = h.render({ turnstileSiteKey: '', onUseInSandbox: vi.fn() });
    await flushMicrotasks();
    tree = h.render({ turnstileSiteKey: '', onUseInSandbox: vi.fn() });

    // Open preview modal via the card's onInspect prop
    const cardNode = findVNode(
      tree,
      (n) => typeof n.type === 'function' && typeof n.props.onInspect === 'function',
    );
    expect(cardNode).not.toBeNull();
    (cardNode!.props.onInspect as () => void)();

    // Re-rendering with inspectClip set must NOT throw and must display screen_add fallback label & aeTip
    expect(() => {
      tree = h.render({ turnstileSiteKey: '', onUseInSandbox: vi.fn() });
    }).not.toThrow();

    const fallbackLabel = findVNode(
      tree,
      (n) => n.type === 'span' && n.props.children === VFX_BLEND_META.screen_add.label,
    );
    const fallbackTip = findVNode(
      tree,
      (n) => n.type === 'p' && n.props.children === VFX_BLEND_META.screen_add.aeTip,
    );
    expect(fallbackLabel).not.toBeNull();
    expect(fallbackTip).not.toBeNull();

    h.unmount();
  });
});
