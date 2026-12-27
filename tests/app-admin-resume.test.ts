import { afterEach, describe, expect, it, vi } from 'vitest';
import { SAMPLE_SCRIPTS } from '../src/shared/sample-scripts.ts';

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

interface MockVNode {
  type: unknown;
  props: Record<string, unknown>;
}

const Fragment = Symbol('Fragment');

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

vi.mock('react/jsx-runtime', () => ({
  Fragment,
  jsx: (type: unknown, props: Record<string, unknown>) => ({ type, props }),
  jsxs: (type: unknown, props: Record<string, unknown>) => ({ type, props }),
}));

interface MockSandboxInstance {
  id: number;
  disposed: boolean;
  runs: string[];
  run: ReturnType<typeof vi.fn>;
  sendUiEvent: ReturnType<typeof vi.fn>;
  dispose: ReturnType<typeof vi.fn>;
}

const sandboxInstances: MockSandboxInstance[] = [];

vi.mock('../src/client/sandbox/sandbox-client.ts', () => ({
  AeSandboxClient: vi.fn(function () {
    const inst: MockSandboxInstance = {
      id: sandboxInstances.length + 1,
      disposed: false,
      runs: [],
      run: vi.fn(async (source: string) => {
        if (inst.disposed) {
          throw new Error(`Called run on disposed sandbox #${inst.id}`);
        }
        inst.runs.push(source);
        return {
          uiRoot: null,
          comps: [],
          activeCompId: null,
          logs: [],
          executionMs: 1,
          isolationMode: 'iframe-worker-csp',
        };
      }),
      sendUiEvent: vi.fn(async () => ({
        uiRoot: null,
        comps: [],
        activeCompId: null,
        logs: [],
        executionMs: 1,
        isolationMode: 'iframe-worker-csp',
      })),
      dispose: vi.fn(() => {
        inst.disposed = true;
      }),
    };
    sandboxInstances.push(inst);
    return inst;
  }),
}));

// Stub heavy child components so JSX trees stay pure in Node without DOM imports
vi.mock('../src/client/components/CodeEditor.tsx', () => ({ CodeEditor: () => null }));
vi.mock('../src/client/components/CompViewport.tsx', () => ({ CompViewport: () => null }));
vi.mock('../src/client/components/ScriptUIRenderer.tsx', () => ({ ScriptUIRenderer: () => null }));
vi.mock('../src/client/components/SecurityReportPanel.tsx', () => ({ SecurityReportPanel: () => null }));
vi.mock('../src/client/components/UploadModal.tsx', () => ({ UploadModal: () => null }));
vi.mock('../src/client/components/VirtualAssetsBar.tsx', () => ({ VirtualAssetsBar: () => null }));
vi.mock('../src/client/components/AdminDashboard.tsx', () => ({ AdminDashboard: () => null }));
vi.mock('../src/client/components/AuthorManageModal.tsx', () => ({
  AuthorManageModal: () => null,
  getLocalManageToken: () => '',
  saveLocalManageToken: () => {},
}));
vi.mock('../src/client/components/EmbedCodeModal.tsx', () => ({ EmbedCodeModal: () => null }));
vi.mock('../src/client/components/EmbedView.tsx', () => ({ EmbedView: () => null }));
vi.mock('../src/client/components/FeedbackPanel.tsx', () => ({ FeedbackPanel: () => null }));
vi.mock('../src/client/components/VersionsPanel.tsx', () => ({ VersionsPanel: () => null }));
vi.mock('../src/client/components/VfxGallery.tsx', () => ({ VfxGallery: () => null }));
vi.mock('../src/client/components/ScriptSidebar.tsx', () => ({
  ScriptSidebar: () => null,
  TierIcon: () => null,
}));
vi.mock('../src/client/components/InstallGuideModal.tsx', () => ({ InstallGuideModal: () => null }));
vi.mock('../src/client/components/StudioHeader.tsx', () => ({
  ManageTokenBanner: () => null,
  ScriptActionHeader: () => null,
  StudioTopBar: () => null,
}));

import { App } from '../src/client/App.tsx';
import { AdminDashboard } from '../src/client/components/AdminDashboard.tsx';
import { CodeEditor } from '../src/client/components/CodeEditor.tsx';
import { StudioTopBar } from '../src/client/components/StudioHeader.tsx';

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

function renderApp(): unknown {
  hookState.stateIdx = 0;
  hookState.refIdx = 0;
  hookState.cbIdx = 0;
  hookState.memoIdx = 0;
  hookState.effectIdx = 0;
  const tree = App({});
  for (const eff of hookState.effects) {
    if (eff.pending) {
      eff.pending = false;
      eff.cleanup?.();
      const nextCleanup = eff.create();
      eff.cleanup = typeof nextCleanup === 'function' ? nextCleanup : undefined;
    }
  }
  return tree;
}

function unmountApp(): void {
  for (const eff of hookState.effects) {
    eff.cleanup?.();
    eff.cleanup = undefined;
  }
  hookState.states = [];
  hookState.refs = [];
  hookState.callbacks = [];
  hookState.memos = [];
  hookState.effects = [];
}

async function flushMicrotasks(): Promise<void> {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
  }
}

describe('App /admin round-trip sandbox & route recovery', () => {
  afterEach(() => {
    unmountApp();
    sandboxInstances.length = 0;
    vi.unstubAllGlobals();
  });

  it('replays unsaved editorSource in new sandbox when returning without openScriptId and loads openScriptId after new sandbox is ready', async () => {
    const pushStateSpy = vi.fn((_data: unknown, _unused: string, url?: string | URL | null) => {
      if (typeof url === 'string') {
        fakeWindow.location.pathname = url;
      }
    });
    const fakeWindow = {
      location: { pathname: `/s/${SAMPLE_SCRIPTS[0].id}`, origin: 'https://ae.example.com' },
      history: { pushState: pushStateSpy },
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    };

    vi.stubGlobal('window', fakeWindow);
    vi.stubGlobal('localStorage', { getItem: () => '{}', setItem: () => {} });
    vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ ok: true }), { status: 200 })));

    // 1. Initial Studio boot on sample[0]
    let tree = renderApp();
    await flushMicrotasks();
    expect(sandboxInstances).toHaveLength(1);
    expect(sandboxInstances[0].runs).toEqual([SAMPLE_SCRIPTS[0].source]);

    // 2. Edit source in CodeEditor -> becomes dirty
    const codeEditorNode = findVNode(tree, (n) => n.type === CodeEditor);
    expect(codeEditorNode).not.toBeNull();
    const unsavedSource = '// user unsaved edits\nvar x = 42;';
    (codeEditorNode!.props.onChange as (v: string) => void)(unsavedSource);
    tree = renderApp();
    expect(findVNode(tree, (n) => n.type === CodeEditor)?.props.value).toBe(unsavedSource);
    expect(
      findVNode(tree, (n) => n.type === 'button' && JSON.stringify(n.props.children).includes('脚本源码'))
        ?.props.children,
    ).toContain(' *');

    // 3. Navigate to /admin -> disposes sandbox #1
    const topBar = findVNode(tree, (n) => n.type === StudioTopBar);
    expect(topBar).not.toBeNull();
    (topBar!.props.onOpenAdmin as () => void)();
    tree = renderApp();
    expect(sandboxInstances[0].disposed).toBe(true);
    expect(sandboxInstances).toHaveLength(1);

    const adminView1 = findVNode(tree, (n) => n.type === AdminDashboard);
    expect(adminView1).not.toBeNull();

    // 4. Return to studio WITHOUT openScriptId -> rebuilds sandbox #2 & replays unsavedSource, keeping isDirty
    (adminView1!.props.onBackToStudio as (openScriptId?: string) => void)();
    tree = renderApp();
    await flushMicrotasks();

    expect(sandboxInstances).toHaveLength(2);
    expect(sandboxInstances[1].disposed).toBe(false);
    expect(sandboxInstances[1].runs).toEqual([unsavedSource]);
    expect(findVNode(tree, (n) => n.type === CodeEditor)?.props.value).toBe(unsavedSource);
    expect(
      findVNode(tree, (n) => n.type === 'button' && JSON.stringify(n.props.children).includes('脚本源码'))
        ?.props.children,
    ).toContain(' *');

    // 5. Enter /admin again -> disposes sandbox #2
    (findVNode(tree, (n) => n.type === StudioTopBar)!.props.onOpenAdmin as () => void)();
    tree = renderApp();
    expect(sandboxInstances[1].disposed).toBe(true);

    // 6. Click "预览" on sample[1] (`openScriptId`) -> does NOT run while sandbox is null, waits until sandbox #3 is ready
    const targetSample = SAMPLE_SCRIPTS[1];
    const adminView2 = findVNode(tree, (n) => n.type === AdminDashboard);
    (adminView2!.props.onBackToStudio as (openScriptId?: string) => void)(targetSample.id);
    expect(sandboxInstances).toHaveLength(2);
    expect(sandboxInstances[1].run).toHaveBeenCalledTimes(1);

    tree = renderApp();
    await flushMicrotasks();
    // Flush one more render so editorSource state from loadScriptById reflects on props
    tree = renderApp();

    expect(sandboxInstances).toHaveLength(3);
    expect(sandboxInstances[2].disposed).toBe(false);
    expect(sandboxInstances[2].runs).toEqual([targetSample.source]);
    expect(findVNode(tree, (n) => n.type === CodeEditor)?.props.value).toBe(targetSample.source);
    expect(
      findVNode(tree, (n) => n.type === 'button' && JSON.stringify(n.props.children).includes('脚本源码'))
        ?.props.children,
    ).not.toContain(' *');
  });
});
