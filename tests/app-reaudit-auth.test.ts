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

vi.mock('../src/client/sandbox/sandbox-client.ts', () => ({
  AeSandboxClient: vi.fn(function () {
    return {
      run: vi.fn(async () => ({
        uiRoot: null,
        comps: [],
        activeCompId: null,
        logs: [],
        executionMs: 1,
        isolationMode: 'iframe-worker-csp',
      })),
      sendUiEvent: vi.fn(async () => ({
        uiRoot: null,
        comps: [],
        activeCompId: null,
        logs: [],
        executionMs: 1,
        isolationMode: 'iframe-worker-csp',
      })),
      dispose: vi.fn(),
    };
  }),
}));

vi.mock('../src/client/components/CodeEditor.tsx', () => ({ CodeEditor: () => null }));
vi.mock('../src/client/components/CompViewport.tsx', () => ({ CompViewport: () => null }));
vi.mock('../src/client/components/ScriptUIRenderer.tsx', () => ({ ScriptUIRenderer: () => null }));
vi.mock('../src/client/components/SecurityReportPanel.tsx', () => ({ SecurityReportPanel: () => null }));
vi.mock('../src/client/components/UploadModal.tsx', () => ({ UploadModal: () => null }));
vi.mock('../src/client/components/VirtualAssetsBar.tsx', () => ({ VirtualAssetsBar: () => null }));
vi.mock('../src/client/components/AdminDashboard.tsx', () => ({ AdminDashboard: () => null }));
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
import { SecurityReportPanel } from '../src/client/components/SecurityReportPanel.tsx';
import { ScriptSidebar } from '../src/client/components/ScriptSidebar.tsx';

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
  for (let i = 0; i < 8; i++) {
    await Promise.resolve();
  }
}

describe('App reaudit X-Manage-Token & auth error handling contract', () => {
  afterEach(() => {
    vi.useRealTimers();
    unmountApp();
    vi.unstubAllGlobals();
  });

  it('sends X-Manage-Token on reaudit, surfaces 401 guidance in security tab, and clears errors on script switch', async () => {
    const remoteOne = {
      ...SAMPLE_SCRIPTS[0],
      id: 'remote-1',
      title: 'Remote One',
      filename: 'one.jsx',
      source: 'var one = 1;',
      isSample: false,
      files: [],
    };
    const remoteTwo = {
      ...SAMPLE_SCRIPTS[1],
      id: 'remote-2',
      title: 'Remote Two',
      filename: 'two.jsx',
      source: 'var two = 2;',
      isSample: false,
      files: [],
    };

    const reauditRequests: Array<{ url: string; headers?: Record<string, string> }> = [];
    let reauditCall = 0;
    let resolveDelayedTwo!: (res: Response) => void;
    const delayedTwoPromise = new Promise<Response>((resolve) => {
      resolveDelayedTwo = resolve;
    });

    const storageMap: Record<string, string> = {
      aesh_manage_tokens: JSON.stringify({ 'remote-1': 'aesh_author_secret' }),
    };

    vi.stubGlobal('window', {
      location: { pathname: '/s/remote-1', origin: 'https://ae.example.com' },
      history: { pushState: vi.fn() },
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });
    vi.stubGlobal('localStorage', {
      getItem: (k: string) => storageMap[k] ?? null,
      setItem: (k: string, v: string) => {
        storageMap[k] = v;
      },
    });
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = typeof input === 'string' ? input : String(input);
        if (url === '/api/scripts/remote-1') {
          return new Response(JSON.stringify({ script: remoteOne }), { status: 200 });
        }
        if (url === '/api/scripts/remote-2') {
          return new Response(JSON.stringify({ script: remoteTwo }), { status: 200 });
        }
        if (url === '/api/scripts/remote-1/reaudit') {
          reauditCall++;
          reauditRequests.push({
            url,
            headers: (init?.headers as Record<string, string>) ?? {},
          });
          if (reauditCall === 1) {
            return new Response(JSON.stringify({ script: remoteOne }), { status: 200 });
          }
          return new Response(
            JSON.stringify({ error: '未授权：需要管理员权限或作者管理口令 (X-Manage-Token)' }),
            { status: 401 },
          );
        }
        if (url === '/api/scripts/remote-2/reaudit') {
          reauditRequests.push({
            url,
            headers: (init?.headers as Record<string, string>) ?? {},
          });
          return delayedTwoPromise;
        }
        if (url === '/api/scripts') {
          return new Response(JSON.stringify({ scripts: [remoteOne, remoteTwo] }), { status: 200 });
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }),
    );

    let tree = renderApp();
    await flushMicrotasks();
    tree = renderApp();

    // Switch inspector tab to security -> non-sample script keeps canReaudit=true even for Access admins
    const secTabBtn = findVNode(
      tree,
      (n) => n.type === 'button' && JSON.stringify(n.props.children).includes('安全与 Workers AI 审毒'),
    );
    expect(secTabBtn).not.toBeNull();
    (secTabBtn!.props.onClick as () => void)();
    tree = renderApp();

    // 1. Trigger reaudit when manage token exists in localStorage -> X-Manage-Token header is sent
    const panel1 = findVNode(tree, (n) => n.type === SecurityReportPanel);
    expect(panel1?.props.canReaudit).toBe(true);
    (panel1!.props.onReaudit as () => void)();
    await flushMicrotasks();
    tree = renderApp();

    expect(reauditRequests[0]?.headers?.['X-Manage-Token']).toBe('aesh_author_secret');
    expect(findVNode(tree, (n) => n.type === SecurityReportPanel)?.props.reauditing).toBe(false);

    // 2. Clear local token & retry -> 401 displays actionable error guidance in security tab
    delete storageMap.aesh_manage_tokens;
    (findVNode(tree, (n) => n.type === SecurityReportPanel)!.props.onReaudit as () => void)();
    await flushMicrotasks();
    tree = renderApp();

    expect(reauditRequests[1]?.headers).toEqual({});
    const errBanner = findVNode(
      tree,
      (n) =>
        n.type === 'div' &&
        typeof n.props.children === 'string' &&
        n.props.children.includes('作者管理'),
    );
    expect(errBanner).not.toBeNull();

    // 3. Switch to remote-2 -> error clears immediately, reaudit can fire without token (for CF Access admin),
    //    and switching away back to remote-1 before remote-2 completes ignores stale completion cleanly
    const sidebar = findVNode(tree, (n) => n.type === ScriptSidebar);
    (sidebar!.props.onSelect as (id: string) => void)('remote-2');
    await flushMicrotasks();
    tree = renderApp();

    expect(
      findVNode(
        tree,
        (n) =>
          n.type === 'div' &&
          typeof n.props.children === 'string' &&
          n.props.children.includes('作者管理'),
      ),
    ).toBeNull();
    expect(findVNode(tree, (n) => n.type === SecurityReportPanel)?.props.canReaudit).toBe(true);

    (findVNode(tree, (n) => n.type === SecurityReportPanel)!.props.onReaudit as () => void)();
    tree = renderApp();
    expect(findVNode(tree, (n) => n.type === SecurityReportPanel)?.props.reauditing).toBe(true);

    (findVNode(tree, (n) => n.type === ScriptSidebar)!.props.onSelect as (id: string) => void)(
      'remote-1',
    );
    await flushMicrotasks();
    tree = renderApp();
    expect(findVNode(tree, (n) => n.type === SecurityReportPanel)?.props.reauditing).toBe(false);

    resolveDelayedTwo(new Response(JSON.stringify({ error: 'late' }), { status: 409 }));
    await flushMicrotasks();
    tree = renderApp();
    expect(findVNode(tree, (n) => n.type === SecurityReportPanel)?.props.reauditing).toBe(false);
    expect(findVNode(tree, (n) => n.type === ScriptSidebar)?.props.selectedId).toBe('remote-1');
  });

  it('sends saved aesh_admin_key from sessionStorage and prevents stale auditing polling from corrupting activeScriptIdRef', async () => {
    vi.useFakeTimers();
    const auditingA = {
      ...SAMPLE_SCRIPTS[0],
      id: 'audit-a',
      title: 'Auditing A',
      filename: 'audit-a.jsx',
      source: 'var a = 1;',
      status: 'auditing' as const,
      isSample: false,
      files: [],
    };
    const publishedB = {
      ...SAMPLE_SCRIPTS[1],
      id: 'script-b',
      title: 'Script B',
      filename: 'script-b.jsx',
      source: 'var b = 2;',
      status: 'published' as const,
      isSample: false,
      files: [],
    };

    let fetchACount = 0;
    let resolvePendingPollA!: (res: Response) => void;
    const pendingPollA = new Promise<Response>((resolve) => {
      resolvePendingPollA = resolve;
    });
    const sentReauditHeaders: Array<Record<string, string>> = [];

    vi.stubGlobal('window', {
      location: { pathname: '/s/audit-a', origin: 'https://ae.example.com' },
      history: { pushState: vi.fn() },
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });
    vi.stubGlobal('localStorage', {
      getItem: () => null,
      setItem: vi.fn(),
    });
    vi.stubGlobal('sessionStorage', {
      getItem: (k: string) => (k === 'aesh_admin_key' ? 'saved-admin-secret' : null),
    });
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = typeof input === 'string' ? input : String(input);
        if (url === '/api/scripts/audit-a') {
          fetchACount++;
          if (fetchACount === 1) {
            return new Response(JSON.stringify({ script: auditingA }), { status: 200 });
          }
          return pendingPollA;
        }
        if (url === '/api/scripts/script-b') {
          return new Response(JSON.stringify({ script: publishedB }), { status: 200 });
        }
        if (url === '/api/scripts/script-b/reaudit') {
          sentReauditHeaders.push((init?.headers as Record<string, string>) ?? {});
          return new Response(
            JSON.stringify({ script: { ...publishedB, title: 'Script B Reaudited' } }),
            { status: 200 },
          );
        }
        if (url === '/api/scripts') {
          return new Response(JSON.stringify({ scripts: [auditingA, publishedB] }), { status: 200 });
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }),
    );

    let tree = renderApp();
    await flushMicrotasks();
    tree = renderApp(); // Mount auditing polling interval for audit-a

    // Advance 1500ms so poll #1 for audit-a starts and remains pending
    await vi.advanceTimersByTimeAsync(1500);
    expect(fetchACount).toBe(2);

    // Switch to script-b while audit-a's poll is still in flight
    (findVNode(tree, (n) => n.type === ScriptSidebar)!.props.onSelect as (id: string) => void)(
      'script-b',
    );
    await flushMicrotasks();
    tree = renderApp();

    // Now resolve the stale poll from audit-a (simulating response arriving despite cleanup)
    resolvePendingPollA(
      new Response(JSON.stringify({ script: { ...auditingA, status: 'published' } }), { status: 200 }),
    );
    await flushMicrotasks();
    tree = renderApp();

    // Switch to security tab and verify script-b remains active AND reaudit sends X-Admin-Key cleanly
    const secTabBtn = findVNode(
      tree,
      (n) => n.type === 'button' && JSON.stringify(n.props.children).includes('安全与 Workers AI 审毒'),
    );
    (secTabBtn!.props.onClick as () => void)();
    tree = renderApp();
    (findVNode(tree, (n) => n.type === SecurityReportPanel)!.props.onReaudit as () => void)();
    await flushMicrotasks();
    tree = renderApp();

    expect(sentReauditHeaders).toHaveLength(1);
    expect(sentReauditHeaders[0]['X-Admin-Key']).toBe('saved-admin-secret');
    expect(findVNode(tree, (n) => n.type === ScriptSidebar)?.props.selectedId).toBe('script-b');
    expect(findVNode(tree, (n) => n.type === SecurityReportPanel)?.props.reauditing).toBe(false);
  });
});
