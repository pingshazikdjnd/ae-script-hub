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
import { AuthorManageModal } from '../src/client/components/AuthorManageModal.tsx';
import { CodeEditor } from '../src/client/components/CodeEditor.tsx';
import { ScriptUIRenderer } from '../src/client/components/ScriptUIRenderer.tsx';
import { SecurityReportPanel } from '../src/client/components/SecurityReportPanel.tsx';
import { ScriptActionHeader, StudioTopBar } from '../src/client/components/StudioHeader.tsx';
import { VirtualAssetsBar, type VirtualAssetsUpdater } from '../src/client/components/VirtualAssetsBar.tsx';
import { ScriptSidebar } from '../src/client/components/ScriptSidebar.tsx';
import type { VirtualAssetsInput } from '../src/shared/types.ts';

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

function mountStrictModeApp(): unknown {
  hookState.stateIdx = 0;
  hookState.refIdx = 0;
  hookState.cbIdx = 0;
  hookState.memoIdx = 0;
  hookState.effectIdx = 0;
  const tree = App({});
  // StrictMode pass 1: run initial effects
  for (const eff of hookState.effects) {
    if (eff.pending) {
      eff.pending = false;
      const nextCleanup = eff.create();
      eff.cleanup = typeof nextCleanup === 'function' ? nextCleanup : undefined;
    }
  }
  // StrictMode simulated unmount: run all cleanups cleanly without clearing refs
  for (const eff of hookState.effects) {
    eff.cleanup?.();
    eff.cleanup = undefined;
  }
  // StrictMode pass 2: re-run all effects against the same committed ref bags
  for (const eff of hookState.effects) {
    const nextCleanup = eff.create();
    eff.cleanup = typeof nextCleanup === 'function' ? nextCleanup : undefined;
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
  for (let i = 0; i < 8; i++) {
    await Promise.resolve();
  }
}

describe('App /admin round-trip sandbox & route recovery', () => {
  afterEach(() => {
    unmountApp();
    sandboxInstances.length = 0;
    vi.unstubAllGlobals();
  });

  it('re-fetches deep link /s/:id cleanly under React StrictMode double-mount', async () => {
    const popListeners = new Set<() => void>();
    const fakeWindow = {
      location: { pathname: '/s/remote-123', origin: 'https://ae.example.com' },
      history: { pushState: vi.fn() },
      addEventListener: vi.fn((type: string, cb: () => void) => {
        if (type === 'popstate') popListeners.add(cb);
      }),
      removeEventListener: vi.fn((type: string, cb: () => void) => {
        if (type === 'popstate') popListeners.delete(cb);
      }),
    };

    const remoteScriptDetail = {
      ...SAMPLE_SCRIPTS[0],
      id: 'remote-123',
      title: 'Remote Community Script',
      filename: 'remote-123.jsx',
      source: '// remote-123 loaded cleanly\nvar target = 123;',
      isSample: false,
      files: [],
    };

    const scriptFetchSignals: AbortSignal[] = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : String(input);
      if (url === '/api/scripts/remote-123') {
        const sig = init?.signal;
        if (sig) scriptFetchSignals.push(sig);
        if (scriptFetchSignals.length === 1) {
          // Simulate pending first StrictMode request aborted on cleanup
          return new Promise<Response>((_resolve, reject) => {
            sig?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')), {
              once: true,
            });
          });
        }
        return new Response(JSON.stringify({ script: remoteScriptDetail }), { status: 200 });
      }
      if (url === '/api/scripts') {
        return new Response(JSON.stringify({ scripts: [] }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    });

    vi.stubGlobal('window', fakeWindow);
    vi.stubGlobal('localStorage', { getItem: () => '{}', setItem: () => {} });
    vi.stubGlobal('fetch', fetchMock);

    mountStrictModeApp();
    await flushMicrotasks();
    const tree = renderApp();

    // First StrictMode mount request was aborted; second mount re-issued request without aborting
    expect(scriptFetchSignals).toHaveLength(2);
    expect(scriptFetchSignals[0].aborted).toBe(true);
    expect(scriptFetchSignals[1].aborted).toBe(false);

    expect(sandboxInstances).toHaveLength(2);
    expect(sandboxInstances[0].disposed).toBe(true);
    expect(sandboxInstances[1].disposed).toBe(false);
    expect(sandboxInstances[1].runs).toEqual([remoteScriptDetail.source]);

    const actionHeader = findVNode(tree, (n) => n.type === ScriptActionHeader);
    expect((actionHeader?.props.script as { id?: string })?.id).toBe('remote-123');
    expect(findVNode(tree, (n) => n.type === CodeEditor)?.props.value).toBe(remoteScriptDetail.source);
  });

  it('replays unsaved editorSource & enables handleUiEvent on direct return, loads openScriptId, and handles popstate from /admin', async () => {
    const popListeners = new Set<() => void>();
    const pushStateSpy = vi.fn((_data: unknown, _unused: string, url?: string | URL | null) => {
      if (typeof url === 'string') {
        fakeWindow.location.pathname = url;
      }
    });
    const fakeWindow = {
      location: { pathname: `/s/${SAMPLE_SCRIPTS[0].id}`, origin: 'https://ae.example.com' },
      history: { pushState: pushStateSpy },
      addEventListener: vi.fn((type: string, cb: () => void) => {
        if (type === 'popstate') popListeners.add(cb);
      }),
      removeEventListener: vi.fn((type: string, cb: () => void) => {
        if (type === 'popstate') popListeners.delete(cb);
      }),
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
    tree = renderApp();

    expect(sandboxInstances).toHaveLength(2);
    expect(sandboxInstances[1].disposed).toBe(false);
    expect(sandboxInstances[1].runs).toEqual([unsavedSource]);
    expect(findVNode(tree, (n) => n.type === CodeEditor)?.props.value).toBe(unsavedSource);
    expect(
      findVNode(tree, (n) => n.type === 'button' && JSON.stringify(n.props.children).includes('脚本源码'))
        ?.props.children,
    ).toContain(' *');

    // Interactive ScriptUI click must dispatch cleanly into rebuilt sandbox #2
    const uiRenderer = findVNode(tree, (n) => n.type === ScriptUIRenderer);
    expect(uiRenderer).not.toBeNull();
    await (uiRenderer!.props.onEvent as (ev: { type: 'click'; nodeId: string }) => Promise<void>)({
      type: 'click',
      nodeId: 'btn-1',
    });
    expect(sandboxInstances[1].sendUiEvent).toHaveBeenCalledWith({ type: 'click', nodeId: 'btn-1' });

    // 5. Enter /admin again -> disposes sandbox #2
    (findVNode(tree, (n) => n.type === StudioTopBar)!.props.onOpenAdmin as () => void)();
    tree = renderApp();
    expect(sandboxInstances[1].disposed).toBe(true);

    // 6. Browser popstate back from /admin to /s/<sample[1]> waits for sandbox #3 before running
    const targetSample = SAMPLE_SCRIPTS[1];
    fakeWindow.location.pathname = `/s/${targetSample.id}`;
    for (const cb of popListeners) cb();
    expect(sandboxInstances).toHaveLength(2);
    expect(sandboxInstances[1].run).toHaveBeenCalledTimes(1);

    tree = renderApp();
    await flushMicrotasks();
    tree = renderApp();

    expect(sandboxInstances).toHaveLength(3);
    expect(sandboxInstances[2].disposed).toBe(false);
    expect(sandboxInstances[2].runs).toEqual([targetSample.source]);
    expect(findVNode(tree, (n) => n.type === CodeEditor)?.props.value).toBe(targetSample.source);
    expect(
      findVNode(tree, (n) => n.type === 'button' && JSON.stringify(n.props.children).includes('脚本源码'))
        ?.props.children,
    ).not.toContain(' *');

    // 7. Re-enter /admin and test Preview button (onBackToStudio(openScriptId)) too
    (findVNode(tree, (n) => n.type === StudioTopBar)!.props.onOpenAdmin as () => void)();
    tree = renderApp();
    expect(sandboxInstances[2].disposed).toBe(true);

    const previewTarget = SAMPLE_SCRIPTS[0];
    const adminView2 = findVNode(tree, (n) => n.type === AdminDashboard);
    (adminView2!.props.onBackToStudio as (openScriptId?: string) => void)(previewTarget.id);
    expect(sandboxInstances).toHaveLength(3);
    expect(sandboxInstances[2].run).toHaveBeenCalledTimes(1);

    tree = renderApp();
    await flushMicrotasks();
    tree = renderApp();

    expect(sandboxInstances).toHaveLength(4);
    expect(sandboxInstances[3].runs).toEqual([previewTarget.source]);
    expect(findVNode(tree, (n) => n.type === CodeEditor)?.props.value).toBe(previewTarget.source);
  });

  it('releases running across overlapping UI events, resets reauditing on script change, and preserves cleared slots for functional asset updaters', async () => {
    const remoteA = {
      ...SAMPLE_SCRIPTS[0],
      id: 'remote-a',
      title: 'Remote A',
      filename: 'a.jsx',
      source: 'var a = 1;',
      isSample: false,
      files: [],
    };
    const remoteB = {
      ...SAMPLE_SCRIPTS[1],
      id: 'remote-b',
      title: 'Remote B',
      filename: 'b.jsx',
      source: 'var b = 2;',
      isSample: false,
      files: [],
    };

    let resolveReauditA!: (res: Response) => void;
    const reauditAPromise = new Promise<Response>((resolve) => {
      resolveReauditA = resolve;
    });

    const popListeners = new Set<() => void>();
    const fakeWindow = {
      location: { pathname: '/s/remote-a', origin: 'https://ae.example.com' },
      history: { pushState: vi.fn() },
      addEventListener: vi.fn((type: string, cb: () => void) => {
        if (type === 'popstate') popListeners.add(cb);
      }),
      removeEventListener: vi.fn((type: string, cb: () => void) => {
        if (type === 'popstate') popListeners.delete(cb);
      }),
    };
    const revokeSpy = vi.fn();
    vi.stubGlobal('URL', { revokeObjectURL: revokeSpy });
    vi.stubGlobal('window', fakeWindow);
    vi.stubGlobal('localStorage', { getItem: () => '{}', setItem: () => {} });
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = typeof input === 'string' ? input : String(input);
        if (url === '/api/scripts/remote-a') {
          return new Response(JSON.stringify({ script: remoteA }), { status: 200 });
        }
        if (url === '/api/scripts/remote-b') {
          return new Response(JSON.stringify({ script: remoteB }), { status: 200 });
        }
        if (url === '/api/scripts/remote-a/reaudit') {
          return reauditAPromise;
        }
        if (url === '/api/scripts') {
          return new Response(JSON.stringify({ scripts: [remoteA, remoteB] }), { status: 200 });
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }),
    );

    let tree = renderApp();
    await flushMicrotasks();
    tree = renderApp();

    // 1. Overlapping UI event during executeSource must NOT leave `running` stuck at true
    let resolveRun!: (snap: unknown) => void;
    sandboxInstances[0].run.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveRun = resolve;
        }),
    );
    sandboxInstances[0].sendUiEvent.mockImplementationOnce(async () => ({
      uiRoot: null,
      comps: [],
      activeCompId: null,
      logs: [{ level: 'info', message: 'ui-event-latest', timestamp: 2 }],
      executionMs: 1,
      isolationMode: 'iframe-worker-csp',
    }));

    const headerBefore = findVNode(tree, (n) => n.type === ScriptActionHeader);
    const runPromise = (headerBefore!.props.onRunSandbox as () => Promise<void>)();
    tree = renderApp();
    expect(findVNode(tree, (n) => n.type === ScriptActionHeader)?.props.running).toBe(true);

    const uiEventPromise = (
      findVNode(tree, (n) => n.type === ScriptUIRenderer)!.props.onEvent as (ev: {
        type: 'click';
        nodeId: string;
      }) => Promise<void>
    )({ type: 'click', nodeId: 'btn' });
    await uiEventPromise;

    resolveRun({
      uiRoot: null,
      comps: [],
      activeCompId: null,
      logs: [{ level: 'info', message: 'stale-run-snap', timestamp: 1 }],
      executionMs: 1,
      isolationMode: 'iframe-worker-csp',
    });
    await runPromise;
    tree = renderApp();
    expect(findVNode(tree, (n) => n.type === ScriptActionHeader)?.props.running).toBe(false);

    // 2. Switch to security tab and verify script change during reaudit resets reauditing=false & ignores stale completion
    const secTabBtn = findVNode(
      tree,
      (n) => n.type === 'button' && JSON.stringify(n.props.children).includes('安全与 Workers AI 审毒'),
    );
    expect(secTabBtn).not.toBeNull();
    (secTabBtn!.props.onClick as () => void)();
    tree = renderApp();

    const secPanelA = findVNode(tree, (n) => n.type === SecurityReportPanel);
    expect(secPanelA).not.toBeNull();
    (secPanelA!.props.onReaudit as () => void)();
    tree = renderApp();
    expect(findVNode(tree, (n) => n.type === SecurityReportPanel)?.props.reauditing).toBe(true);

    const sidebar = findVNode(tree, (n) => n.type === ScriptSidebar);
    (sidebar!.props.onSelect as (id: string) => void)('remote-b');
    await flushMicrotasks();
    tree = renderApp();
    expect(findVNode(tree, (n) => n.type === SecurityReportPanel)?.props.reauditing).toBe(false);

    resolveReauditA(
      new Response(
        JSON.stringify({ script: { ...remoteA, title: 'Stale Reaudit A', source: 'var stale = 1;' } }),
        { status: 200 },
      ),
    );
    await flushMicrotasks();
    tree = renderApp();
    expect(findVNode(tree, (n) => n.type === SecurityReportPanel)?.props.reauditing).toBe(false);
    expect(
      (findVNode(tree, (n) => n.type === ScriptActionHeader)?.props.script as { id?: string; source?: string })?.id,
    ).toBe('remote-b');
    expect(
      (findVNode(tree, (n) => n.type === ScriptActionHeader)?.props.script as { source?: string })?.source,
    ).toBe('var b = 2;');
    expect(findVNode(tree, (n) => n.type === ScriptSidebar)?.props.selectedId).toBe('remote-b');

    // 3. Functional asset updater clears video and keeps it cleared when async cover updater arrives after clear
    const assetsBar1 = findVNode(tree, (n) => n.type === VirtualAssetsBar);
    const onAssetsChange = assetsBar1!.props.onChange as (
      next: VirtualAssetsUpdater,
      audioUrl?: string | null,
    ) => void;
    onAssetsChange((prev: VirtualAssetsInput) => ({
      ...prev,
      videoUrl: 'blob:video-temp',
      videoName: 'v.mp4',
      videos: { 'v.mp4': { url: 'blob:video-temp', name: 'v.mp4', width: 1280, height: 720, duration: 5 } },
    }));
    tree = renderApp();

    // Clear video first, then apply functional cover update (asynchronously resolved picker)
    const assetsBar2 = findVNode(tree, (n) => n.type === VirtualAssetsBar);
    const onAssetsChange2 = assetsBar2!.props.onChange as (
      next: VirtualAssetsUpdater,
      audioUrl?: string | null,
    ) => void;
    onAssetsChange2((prev: VirtualAssetsInput) => ({
      ...prev,
      videoUrl: undefined,
      videoName: undefined,
      videos: undefined,
    }));
    onAssetsChange2((prev: VirtualAssetsInput) => ({
      ...prev,
      coverDataUrl: 'data:image/png;base64,AAA=',
      coverName: 'cover.png',
    }));
    tree = renderApp();
    const finalAssets = findVNode(tree, (n) => n.type === VirtualAssetsBar)?.props
      .assets as VirtualAssetsInput;
    expect(finalAssets.videoUrl).toBeUndefined();
    expect(finalAssets.videos).toBeUndefined();
    expect(finalAssets.coverDataUrl).toBe('data:image/png;base64,AAA=');
    expect(revokeSpy).toHaveBeenCalledWith('blob:video-temp');
  });

  it('preserves cleared bundled slots when switching to a 404 script and resets them once a valid script loads', async () => {
    const scriptWithCover = {
      ...SAMPLE_SCRIPTS[0],
      id: 'bundle-a',
      title: 'Bundle A',
      filename: 'bundle-a.jsx',
      source: 'var a = 1;',
      isSample: false,
      files: [{ name: 'cover.png', role: 'asset' as const, byteSize: 4 }],
    };
    const scriptB = {
      ...SAMPLE_SCRIPTS[1],
      id: 'bundle-b',
      title: 'Bundle B',
      filename: 'bundle-b.jsx',
      source: 'var b = 2;',
      isSample: false,
      files: [{ name: 'cover-b.png', role: 'asset' as const, byteSize: 4 }],
    };

    class MockFileReader {
      result: string | null = null;
      onload: (() => void) | null = null;
      onerror: (() => void) | null = null;
      readAsDataURL(blob: Blob) {
        const tag = (blob as unknown as { __tag?: string }).__tag ?? 'A';
        this.result = `data:image/png;base64,${tag}`;
        this.onload?.();
      }
    }
    class MockImage {
      naturalWidth = 720;
      naturalHeight = 720;
      onload: (() => void) | null = null;
      onerror: (() => void) | null = null;
      set src(_v: string) {
        this.onload?.();
      }
    }
    vi.stubGlobal('FileReader', MockFileReader);
    vi.stubGlobal('Image', MockImage);
    vi.stubGlobal('URL', { revokeObjectURL: vi.fn() });
    vi.stubGlobal('localStorage', { getItem: () => '{}', setItem: () => {} });
    const bundleLoc = { pathname: '/s/bundle-a', origin: 'https://ae.example.com' };
    vi.stubGlobal('window', {
      location: bundleLoc,
      history: {
        pushState: vi.fn((_s: unknown, _t: string, url?: string | URL | null) => {
          if (url) bundleLoc.pathname = String(url);
        }),
        replaceState: vi.fn((_s: unknown, _t: string, url?: string | URL | null) => {
          if (url) bundleLoc.pathname = String(url);
        }),
      },
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });

    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = typeof input === 'string' ? input : String(input);
        if (url === '/api/scripts/bundle-a') {
          return new Response(JSON.stringify({ script: scriptWithCover }), { status: 200 });
        }
        if (url === '/api/scripts/bundle-a/files/cover.png') {
          return { ok: true, blob: async () => ({ __tag: 'COVER_A' }) } as unknown as Response;
        }
        if (url === '/api/scripts/missing-404') {
          return new Response(JSON.stringify({ error: 'not found' }), { status: 404 });
        }
        if (url === '/api/scripts/bundle-b') {
          return new Response(JSON.stringify({ script: scriptB }), { status: 200 });
        }
        if (url === '/api/scripts/bundle-b/files/cover-b.png') {
          return { ok: true, blob: async () => ({ __tag: 'COVER_B' }) } as unknown as Response;
        }
        return new Response(JSON.stringify({ scripts: [scriptWithCover, scriptB] }), { status: 200 });
      }),
    );

    let tree = renderApp();
    await flushMicrotasks();
    tree = renderApp();

    const bar1 = findVNode(tree, (n) => n.type === VirtualAssetsBar);
    expect((bar1?.props.assets as VirtualAssetsInput)?.coverDataUrl).toBe('data:image/png;base64,COVER_A');

    // Clear Script A's bundled cover
    (bar1!.props.onChange as (next: VirtualAssetsUpdater) => void)((prev) => ({
      ...prev,
      coverDataUrl: undefined,
      coverName: undefined,
    }));
    tree = renderApp();
    const barCleared = findVNode(tree, (n) => n.type === VirtualAssetsBar);
    expect((barCleared?.props.assets as VirtualAssetsInput)?.coverDataUrl).toBeUndefined();
    expect(barCleared?.props.canReset).toBe(true);

    // Try loading a 404 script -> Script A stays active, selectedId/URL revert cleanly, AND cleared cover does NOT reappear
    const sidebar = findVNode(tree, (n) => n.type === ScriptSidebar);
    (sidebar!.props.onSelect as (id: string) => void)('missing-404');
    await flushMicrotasks();
    tree = renderApp();
    expect(
      (findVNode(tree, (n) => n.type === ScriptActionHeader)?.props.script as { id?: string })?.id,
    ).toBe('bundle-a');
    expect(findVNode(tree, (n) => n.type === ScriptSidebar)?.props.selectedId).toBe('bundle-a');
    expect(window.location.pathname).toBe('/s/bundle-a');
    const barAfter404 = findVNode(tree, (n) => n.type === VirtualAssetsBar);
    expect((barAfter404?.props.assets as VirtualAssetsInput)?.coverDataUrl).toBeUndefined();
    expect(barAfter404?.props.canReset).toBe(true);

    // Now switch to a valid script B -> cleared markers reset cleanly so B's cover appears
    (findVNode(tree, (n) => n.type === ScriptSidebar)!.props.onSelect as (id: string) => void)(
      'bundle-b',
    );
    await flushMicrotasks();
    tree = renderApp();
    const barAfterB = findVNode(tree, (n) => n.type === VirtualAssetsBar);
    expect((barAfterB?.props.assets as VirtualAssetsInput)?.coverDataUrl).toBe('data:image/png;base64,COVER_B');
    expect(barAfterB?.props.canReset).toBe(false);
  });

  it('sends X-Admin-Key on reaudit, handles 409, guards handleAuthorUpdated against cross-script/stale reaudit races, and stops auditing poll on 404', async () => {
    const scriptA = {
      ...SAMPLE_SCRIPTS[0],
      id: 'remote-a',
      title: 'Remote A',
      filename: 'a.jsx',
      source: 'var a = 1;',
      status: 'auditing' as const,
      isSample: false,
    };
    const scriptB = {
      ...SAMPLE_SCRIPTS[1],
      id: 'remote-b',
      title: 'Remote B',
      filename: 'b.jsx',
      source: 'var b = 2;',
      status: 'published' as const,
      isSample: false,
    };

    const winLoc = { pathname: '/s/remote-a', origin: 'https://ae.example.com' };
    vi.stubGlobal('URL', { revokeObjectURL: vi.fn() });
    vi.stubGlobal('localStorage', { getItem: () => '{}', setItem: () => {} });
    vi.stubGlobal('window', {
      location: winLoc,
      history: {
        pushState: vi.fn((_s: unknown, _t: string, url?: string | URL | null) => {
          if (url) winLoc.pathname = String(url);
        }),
        replaceState: vi.fn((_s: unknown, _t: string, url?: string | URL | null) => {
          if (url) winLoc.pathname = String(url);
        }),
      },
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });
    vi.stubGlobal('sessionStorage', {
      getItem: (k: string) => (k === 'aesh_admin_key' ? 'admin-secret-xyz' : null),
      setItem: () => {},
      removeItem: () => {},
    });

    const reauditHeaders: Record<string, string>[] = [];
    let pollCalls = 0;
    let resolveInflightReaudit!: (res: Response) => void;
    let reauditCallCount = 0;

    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url === '/api/scripts/remote-a/reaudit') {
          reauditHeaders.push((init?.headers ?? {}) as Record<string, string>);
          reauditCallCount++;
          if (reauditCallCount === 1) {
            return new Response(JSON.stringify({ error: '版本冲突' }), { status: 409 });
          }
          return new Promise<Response>((resolve) => {
            resolveInflightReaudit = resolve;
          });
        }
        if (url === '/api/scripts/remote-a') {
          pollCalls++;
          if (pollCalls === 1) {
            return new Response(JSON.stringify({ script: scriptA }), { status: 200 });
          }
          // Subsequent auditing poll gets 404 -> polling must stop
          return new Response(JSON.stringify({ error: 'Not found' }), { status: 404 });
        }
        if (url === '/api/scripts/remote-b') {
          return new Response(JSON.stringify({ script: scriptB }), { status: 200 });
        }
        return new Response(JSON.stringify({ scripts: [scriptA, scriptB] }), { status: 200 });
      }),
    );

    vi.useFakeTimers();
    try {
      let tree = renderApp();
      await flushMicrotasks();
      tree = renderApp();

      // 1. Auditing poll stops cleanly after receiving 404
      await vi.advanceTimersByTimeAsync(1600);
      await flushMicrotasks();
      const callsAfter404 = pollCalls;
      expect(callsAfter404).toBe(2);
      await vi.advanceTimersByTimeAsync(6000);
      await flushMicrotasks();
      expect(pollCalls).toBe(callsAfter404);

      // Switch inspector tab to security so reaudit button is rendered
      const securityTabBtn = findVNode(
        tree,
        (n) => n.type === 'button' && JSON.stringify(n.props.children).includes('安全与 Workers AI 审毒'),
      );
      expect(securityTabBtn).not.toBeNull();
      (securityTabBtn!.props.onClick as () => void)();
      tree = renderApp();

      // 2. First reaudit sends X-Admin-Key and surfaces 409 conflict message
      const secPanel1 = findVNode(tree, (n) => n.type === SecurityReportPanel);
      expect(secPanel1).not.toBeNull();
      (secPanel1!.props.onReaudit as () => void)();
      await flushMicrotasks();
      tree = renderApp();
      expect(reauditHeaders[0]['X-Admin-Key']).toBe('admin-secret-xyz');
      expect(JSON.stringify(tree)).toContain('版本冲突');

      // 3. Second reaudit in-flight on A, then handleAuthorUpdated saves v2 of A -> stale reaudit must NOT overwrite v2
      const secPanel2 = findVNode(tree, (n) => n.type === SecurityReportPanel);
      (secPanel2!.props.onReaudit as () => void)();
      tree = renderApp();

      const authorModal = findVNode(tree, (n) => n.type === AuthorManageModal);
      (authorModal!.props.onUpdated as (s: typeof scriptA) => void)({
        ...scriptA,
        title: 'Remote A v2',
        source: 'var a = 222;',
        status: 'published',
      });
      tree = renderApp();

      // Now stale reaudit settles with old title 'Remote A'
      resolveInflightReaudit(
        new Response(JSON.stringify({ script: { ...scriptA, title: 'Stale Reaudit A' } }), { status: 200 }),
      );
      await flushMicrotasks();
      tree = renderApp();
      expect(
        (findVNode(tree, (n) => n.type === ScriptActionHeader)?.props.script as { title?: string })?.title,
      ).toBe('Remote A v2');

      // 4. Switch to B, then a delayed onUpdated for A must NOT overwrite active script B
      (findVNode(tree, (n) => n.type === ScriptSidebar)!.props.onSelect as (id: string) => void)('remote-b');
      await flushMicrotasks();
      tree = renderApp();
      expect(
        (findVNode(tree, (n) => n.type === ScriptActionHeader)?.props.script as { id?: string })?.id,
      ).toBe('remote-b');

      const authorModalB = findVNode(tree, (n) => n.type === AuthorManageModal);
      (authorModalB!.props.onUpdated as (s: typeof scriptA) => void)({
        ...scriptA,
        title: 'Late A Rollback',
        source: 'var a = 999;',
      });
      tree = renderApp();
      expect(
        (findVNode(tree, (n) => n.type === ScriptActionHeader)?.props.script as { id?: string })?.id,
      ).toBe('remote-b');
    } finally {
      vi.useRealTimers();
    }
  });
});
