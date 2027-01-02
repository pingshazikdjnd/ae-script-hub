import { afterEach, describe, expect, it, vi } from 'vitest';
import { SAMPLE_SCRIPTS } from '../src/shared/sample-scripts.ts';
import type {
  SandboxSnapshot,
  ScriptDetail,
  VfxClipRecord,
  VirtualAssetsInput,
} from '../src/shared/types.ts';
import { VFX_MAX_POSTER_BYTES } from '../src/shared/vfx-utils.ts';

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

const sandboxControl = {
  constructorCount: 0,
  disposeCount: 0,
  runCalls: [] as Array<{ source: string; assets?: VirtualAssetsInput }>,
  runImpl: async (_source: string, _assets?: VirtualAssetsInput): Promise<SandboxSnapshot> => ({
    uiRoot: null,
    comps: [],
    activeCompId: null,
    logs: [],
    executionMs: 5,
    isolationMode: 'iframe-worker-csp',
  }),
};

vi.mock('../src/client/sandbox/sandbox-client.ts', () => ({
  AeSandboxClient: vi.fn(function () {
    sandboxControl.constructorCount++;
    return {
      run: vi.fn(async (source: string, assets?: VirtualAssetsInput) => {
        sandboxControl.runCalls.push({ source, assets });
        return sandboxControl.runImpl(source, assets);
      }),
      sendUiEvent: vi.fn(async () => sandboxControl.runImpl('')),
      dispose: vi.fn(() => {
        sandboxControl.disposeCount++;
      }),
    };
  }),
}));

const bundleAssetsMock = vi.hoisted(() => ({
  loadBundledPreviewAssets: vi.fn(async (): Promise<VirtualAssetsInput> => ({})),
}));

vi.mock('../src/client/utils/bundle-assets.ts', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/client/utils/bundle-assets.ts')>();
  return {
    ...actual,
    loadBundledPreviewAssets: (...args: Parameters<typeof actual.loadBundledPreviewAssets>) =>
      bundleAssetsMock.loadBundledPreviewAssets(...(args as [])),
  };
});

vi.mock('../src/client/components/CodeEditor.tsx', () => ({ CodeEditor: () => null }));
vi.mock('../src/client/components/CompViewport.tsx', () => ({ CompViewport: () => null }));
vi.mock('../src/client/components/ScriptUIRenderer.tsx', () => ({ ScriptUIRenderer: () => null }));
vi.mock('../src/client/components/TurnstileWidget.tsx', () => ({ TurnstileWidget: () => null }));
vi.mock('../src/client/components/VfxGallery.tsx', () => ({ VfxGallery: () => null }));

import { App } from '../src/client/App.tsx';
import { AdminDashboard } from '../src/client/components/AdminDashboard.tsx';
import { EmbedCodeModal } from '../src/client/components/EmbedCodeModal.tsx';
import { EmbedView } from '../src/client/components/EmbedView.tsx';
import { FeedbackPanel } from '../src/client/components/FeedbackPanel.tsx';
import { ScriptSidebar } from '../src/client/components/ScriptSidebar.tsx';
import { UploadModal } from '../src/client/components/UploadModal.tsx';
import { VersionsPanel } from '../src/client/components/VersionsPanel.tsx';
import { VfxGallery } from '../src/client/components/VfxGallery.tsx';
import { VfxUploadModal } from '../src/client/components/VfxUploadModal.tsx';
import { VirtualAssetsBar } from '../src/client/components/VirtualAssetsBar.tsx';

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

function findAllVNodes(root: unknown, predicate: (node: MockVNode) => boolean): MockVNode[] {
  const out: MockVNode[] = [];
  const walk = (item: unknown) => {
    if (!item || typeof item !== 'object') return;
    if (Array.isArray(item)) {
      for (const child of item) walk(child);
      return;
    }
    const node = item as MockVNode;
    if ('type' in node && 'props' in node) {
      if (predicate(node)) out.push(node);
      if (node.props && 'children' in node.props) walk(node.props.children);
    }
  };
  walk(root);
  return out;
}

function collectText(root: unknown): string {
  if (typeof root === 'string' || typeof root === 'number') return String(root);
  if (!root || typeof root !== 'object') return '';
  if (Array.isArray(root)) return root.map(collectText).join('');
  const node = root as MockVNode;
  if (node.props && 'children' in node.props) return collectText(node.props.children);
  return '';
}

function createHarness<P>(Component: React.FC<P>) {
  const state = createHookState();
  const render = (props: P): unknown => {
    activeHooks = state;
    state.stateIdx = 0;
    state.refIdx = 0;
    state.cbIdx = 0;
    state.memoIdx = 0;
    state.effectIdx = 0;
    const tree = Component(props);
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

function makeFakeSessionStorage(initial: Record<string, string> = {}) {
  const store = new Map<string, string>(Object.entries(initial));
  return {
    getItem: vi.fn((k: string) => store.get(k) ?? null),
    setItem: vi.fn((k: string, v: string) => {
      store.set(k, v);
    }),
    removeItem: vi.fn((k: string) => {
      store.delete(k);
    }),
    _store: store,
  };
}

afterEach(() => {
  vi.useRealTimers();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
  sandboxControl.constructorCount = 0;
  sandboxControl.disposeCount = 0;
  sandboxControl.runCalls = [];
  sandboxControl.runImpl = async () => ({
    uiRoot: null,
    comps: [],
    activeCompId: null,
    logs: [],
    executionMs: 5,
    isolationMode: 'iframe-worker-csp',
  });
  bundleAssetsMock.loadBundledPreviewAssets.mockReset();
  bundleAssetsMock.loadBundledPreviewAssets.mockResolvedValue({});
});

describe('P2 #1 — AdminDashboard 401 unlock flow, VFX KPI stats, and logout', () => {
  it('clears sessionStorage aesh_admin_key on 401 and displays unlock error banner', async () => {
    const ss = makeFakeSessionStorage({ aesh_admin_key: 'stale-secret' });
    vi.stubGlobal('sessionStorage', ss);
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(JSON.stringify({ error: 'unauthorized' }), { status: 401 })),
    );

    const h = createHarness(AdminDashboard);
    h.render({ onBackToStudio: vi.fn() });
    await flushMicrotasks();
    const tree = h.render({ onBackToStudio: vi.fn() });

    expect(ss.removeItem).toHaveBeenCalledWith('aesh_admin_key');
    expect(ss._store.has('aesh_admin_key')).toBe(false);
    expect(collectText(tree)).toContain('密钥无效或权限已过期，请重新输入管理员密钥');

    h.unmount();
  });

  it('displays VFX KPI stats on VFX tab and clears stored key on logout', async () => {
    const ss = makeFakeSessionStorage({ aesh_admin_key: 'valid-secret' });
    vi.stubGlobal('sessionStorage', ss);
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url === '/api/admin/scripts') {
          return new Response(
            JSON.stringify({
              auth: { ok: true, actor: 'admin', method: 'admin-secret' },
              stats: {
                total: 10,
                published: 8,
                flagged: 1,
                auditing: 0,
                rejected: 1,
                totalBytes: 2048,
              },
              scripts: [],
            }),
            { status: 200 },
          );
        }
        if (url === '/api/admin/vfx') {
          return new Response(
            JSON.stringify({
              clips: [],
              stats: {
                total: 7,
                published: 5,
                hidden: 2,
                totalBytes: 3 * 1024 * 1024,
              },
            }),
            { status: 200 },
          );
        }
        return new Response(JSON.stringify({}), { status: 200 });
      }),
    );

    const h = createHarness(AdminDashboard);
    h.render({ onBackToStudio: vi.fn() });
    await flushMicrotasks();
    let tree = h.render({ onBackToStudio: vi.fn() });

    // Default scripts tab shows script KPI stats
    expect(collectText(tree)).toContain('总托管脚本');

    // Switch to VFX tab -> shows VFX KPI stats instead of script KPI cards
    const vfxTabBtn = findVNode(
      tree,
      (n) => n.type === 'button' && collectText(n).includes('特效短片管理'),
    );
    expect(vfxTabBtn).not.toBeNull();
    (vfxTabBtn!.props.onClick as () => void)();
    tree = h.render({ onBackToStudio: vi.fn() });

    const vfxText = collectText(tree);
    expect(vfxText).toContain('总特效短片');
    expect(vfxText).toContain('已隐藏下架');
    expect(vfxText).toContain('3.00 MB');
    expect(vfxText).not.toContain('总托管脚本');

    // Click logout button -> clears sessionStorage and displays unlock card
    const logoutBtn = findVNode(
      tree,
      (n) => n.type === 'button' && collectText(n).includes('退出管理'),
    );
    expect(logoutBtn).not.toBeNull();
    (logoutBtn!.props.onClick as () => void)();
    tree = h.render({ onBackToStudio: vi.fn() });

    expect(ss.removeItem).toHaveBeenCalledWith('aesh_admin_key');
    expect(ss._store.has('aesh_admin_key')).toBe(false);
    expect(collectText(tree)).toContain('管理员身份验证');

    h.unmount();
  });
});

describe('P2 #2 — VfxUploadModal probe race, cleanup & vertical poster cap', () => {
  it('ignores stale File A probe when File B is picked and caps vertical poster size', async () => {
    const revokedUrls: string[] = [];
    let urlCounter = 0;
    vi.stubGlobal('URL', {
      createObjectURL: vi.fn(() => `blob:vfx-${++urlCounter}`),
      revokeObjectURL: vi.fn((u: string) => {
        revokedUrls.push(u);
      }),
    });

    interface FakeVideoEl {
      preload: string;
      muted: boolean;
      playsInline: boolean;
      duration: number;
      videoWidth: number;
      videoHeight: number;
      currentTime: number;
      src: string;
      onloadedmetadata: (() => void) | null;
      onseeked: (() => void) | null;
      onerror: (() => void) | null;
      pause: ReturnType<typeof vi.fn>;
      removeAttribute: ReturnType<typeof vi.fn>;
      load: ReturnType<typeof vi.fn>;
    }

    const createdVideos: FakeVideoEl[] = [];
    const createdCanvases: Array<{ width: number; height: number }> = [];
    let nextPosterSize = VFX_MAX_POSTER_BYTES + 100;

    vi.stubGlobal('document', {
      createElement: vi.fn((tag: string) => {
        if (tag === 'video') {
          const el: FakeVideoEl = {
            preload: '',
            muted: false,
            playsInline: false,
            duration: 5,
            videoWidth: 1080,
            videoHeight: 1920,
            currentTime: 0,
            src: '',
            onloadedmetadata: null,
            onseeked: null,
            onerror: null,
            pause: vi.fn(),
            removeAttribute: vi.fn(),
            load: vi.fn(),
          };
          createdVideos.push(el);
          return el;
        }
        if (tag === 'canvas') {
          const c = {
            width: 0,
            height: 0,
            getContext: () => ({ drawImage: vi.fn() }),
            toBlob: (cb: (b: Blob | null) => void) => {
              cb({ size: nextPosterSize } as Blob);
            },
          };
          createdCanvases.push(c);
          return c;
        }
        return {};
      }),
    });

    const h = createHarness(VfxUploadModal);
    let tree = h.render({
      open: true,
      turnstileSiteKey: '',
      onClose: vi.fn(),
      onUploaded: vi.fn(),
    });

    const fileInput = findVNode(tree, (n) => n.type === 'input' && n.props.type === 'file');
    expect(fileInput).not.toBeNull();

    const fileA = { name: 'slow-a.mp4', size: 1024 * 100 } as File;
    const fileB = { name: 'vertical-b.mp4', size: 1024 * 200 } as File;

    // Pick File A (still pending metadata)
    (fileInput!.props.onChange as (e: unknown) => void)({
      target: { files: [fileA], value: 'slow-a.mp4' },
    });
    // Pick File B before A resolves
    (fileInput!.props.onChange as (e: unknown) => void)({
      target: { files: [fileB], value: 'vertical-b.mp4' },
    });

    expect(createdVideos).toHaveLength(2);
    // Resolve File B first (vertical 1080x1920, oversized poster)
    createdVideos[1].onloadedmetadata?.();
    createdVideos[1].onseeked?.();
    await flushMicrotasks();

    // Canvas must cap BOTH width & height: 1080x1920 -> 360x640
    expect(createdCanvases[0].width).toBe(360);
    expect(createdCanvases[0].height).toBe(640);
    // Video element detached on finish
    expect(createdVideos[1].removeAttribute).toHaveBeenCalledWith('src');

    // Now stale File A finishes -> must be ignored and its blob URL revoked immediately
    nextPosterSize = 1000;
    createdVideos[0].onloadedmetadata?.();
    createdVideos[0].onseeked?.();
    await flushMicrotasks();

    expect(revokedUrls).toContain('blob:vfx-1');
    tree = h.render({
      open: true,
      turnstileSiteKey: '',
      onClose: vi.fn(),
      onUploaded: vi.fn(),
    });
    expect(collectText(tree)).toContain('vertical-b.mp4');
    expect(collectText(tree)).not.toContain('slow-a.mp4');

    // Closing modal revokes File B's previewUrl
    h.render({
      open: false,
      turnstileSiteKey: '',
      onClose: vi.fn(),
      onUploaded: vi.fn(),
    });
    expect(revokedUrls).toContain('blob:vfx-2');

    h.unmount();
  });
});

describe('P2 #3 — VersionsPanel script switch race & FeedbackPanel client validation', () => {
  it('VersionsPanel never fetches script A versionId against script B on script switch', async () => {
    const requestedUrls: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        requestedUrls.push(url);
        if (url === '/api/scripts/script-a/versions') {
          return new Response(
            JSON.stringify({
              versions: [
                {
                  id: 'ver-a1',
                  scriptId: 'script-a',
                  versionNumber: 1,
                  versionLabel: 'v1',
                  changelog: 'init',
                  filename: 'a.jsx',
                  byteSize: 100,
                  riskLevel: 'low',
                  createdAt: new Date().toISOString(),
                  isCurrent: true,
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (url === '/api/scripts/script-b/versions') {
          return new Response(
            JSON.stringify({
              versions: [
                {
                  id: 'ver-b1',
                  scriptId: 'script-b',
                  versionNumber: 1,
                  versionLabel: 'v1',
                  changelog: 'init b',
                  filename: 'b.jsx',
                  byteSize: 100,
                  riskLevel: 'low',
                  createdAt: new Date().toISOString(),
                  isCurrent: true,
                },
              ],
            }),
            { status: 200 },
          );
        }
        return new Response(JSON.stringify({ source: '// source' }), { status: 200 });
      }),
    );

    const scriptA: ScriptDetail = { ...SAMPLE_SCRIPTS[0], id: 'script-a', isSample: false };
    const scriptB: ScriptDetail = { ...SAMPLE_SCRIPTS[1], id: 'script-b', isSample: false };

    const h = createHarness(VersionsPanel);
    h.render({
      script: scriptA,
      currentEditorSource: 'var a = 1;',
      isDirty: false,
      onRolledBack: vi.fn(),
    });
    await flushMicrotasks();
    h.render({
      script: scriptA,
      currentEditorSource: 'var a = 1;',
      isDirty: false,
      onRolledBack: vi.fn(),
    });
    await flushMicrotasks();

    // Editing currentEditorSource must NOT re-fetch ver-a1 source
    const countBeforeEdit = requestedUrls.length;
    h.render({
      script: scriptA,
      currentEditorSource: 'var a = 2;',
      isDirty: true,
      onRolledBack: vi.fn(),
    });
    await flushMicrotasks();
    expect(requestedUrls.length).toBe(countBeforeEdit);

    // Switch to script-b -> must NEVER request /api/scripts/script-b/versions/ver-a1/source
    h.render({
      script: scriptB,
      currentEditorSource: 'var b = 1;',
      isDirty: false,
      onRolledBack: vi.fn(),
    });
    await flushMicrotasks();
    h.render({
      script: scriptB,
      currentEditorSource: 'var b = 1;',
      isDirty: false,
      onRolledBack: vi.fn(),
    });
    await flushMicrotasks();

    expect(requestedUrls).not.toContain('/api/scripts/script-b/versions/ver-a1/source');
    expect(requestedUrls).toContain('/api/scripts/script-b/versions/ver-b1/source');

    h.unmount();
  });

  it('FeedbackPanel rejects 1-char content client-side without calling POST fetch', async () => {
    const fetchMock = vi.fn(async () =>
      new Response(
        JSON.stringify({
          feedback: [],
          summary: { total: 0, worksCount: 0, issueCount: 0 },
        }),
        { status: 200 },
      ),
    );
    vi.stubGlobal('fetch', fetchMock);
    vi.stubGlobal('localStorage', { getItem: () => null, setItem: vi.fn() });

    const h = createHarness(FeedbackPanel);
    let tree = h.render({ scriptId: 'script-1', isSample: false, turnstileSiteKey: '' });
    await flushMicrotasks();
    tree = h.render({ scriptId: 'script-1', isSample: false, turnstileSiteKey: '' });

    // Initial GET happened once; reset mock to verify submit does not call fetch
    fetchMock.mockClear();

    const textarea = findVNode(tree, (n) => n.type === 'textarea');
    expect(textarea).not.toBeNull();
    (textarea!.props.onChange as (e: { target: { value: string } }) => void)({
      target: { value: 'a' },
    });
    tree = h.render({ scriptId: 'script-1', isSample: false, turnstileSiteKey: '' });

    const form = findVNode(tree, (n) => n.type === 'form');
    expect(form).not.toBeNull();
    await (form!.props.onSubmit as (e: { preventDefault: () => void }) => Promise<void>)({
      preventDefault: vi.fn(),
    });
    tree = h.render({ scriptId: 'script-1', isSample: false, turnstileSiteKey: '' });

    expect(fetchMock).not.toHaveBeenCalled();
    expect(collectText(tree)).toContain('至少需要 2 个字符');

    h.unmount();
  });
});

describe('P2 #4 — UploadModal file re-selection & companion count validation', () => {
  it('warns when >10 companions are selected and clears file input value on pick', async () => {
    const h = createHarness(UploadModal);
    let tree = h.render({
      open: true,
      turnstileSiteKey: '',
      onClose: vi.fn(),
      onUploaded: vi.fn(),
    });

    const fileInputs = findAllVNodes(tree, (n) => n.type === 'input' && n.props.type === 'file');
    expect(fileInputs).toHaveLength(2);
    const companionInput = fileInputs[1];

    const files: File[] = Array.from({ length: 12 }, (_, idx) => ({
      name: `helper_${idx + 1}.txt`,
      size: 16,
      type: 'text/plain',
      text: async () => `content ${idx + 1}`,
    })) as unknown as File[];

    const targetObj = { files, value: 'C:\\fakepath\\helper_1.txt' };
    (companionInput.props.onChange as (e: { target: typeof targetObj }) => void)({
      target: targetObj,
    });
    expect(targetObj.value).toBe('');

    await flushMicrotasks();
    tree = h.render({
      open: true,
      turnstileSiteKey: '',
      onClose: vi.fn(),
      onUploaded: vi.fn(),
    });

    const text = collectText(tree);
    expect(text).toContain('10/10');
    expect(text).toContain('配套文件最多支持 10 个');
    expect(text).toContain('2 个文件');

    h.unmount();
  });
});

describe('P2 #5 — EmbedCodeModal escaping & smooth height input', () => {
  it('escapes &, <, >, ", \' in iframe title and allows typing 480 without premature 320 snap', () => {
    vi.stubGlobal('window', { location: { origin: 'https://hub.example.com' } });
    const xssScript: ScriptDetail = {
      ...SAMPLE_SCRIPTS[0],
      id: 'demo-1',
      title: `A & B <script>"quote" 'single'</script>`,
    };

    const h = createHarness(EmbedCodeModal);
    let tree = h.render({ open: true, script: xssScript, onClose: vi.fn() });

    const pre = findVNode(tree, (n) => n.type === 'pre');
    const snippet = collectText(pre);
    expect(snippet).toContain(
      'title="A &amp; B &lt;script&gt;&quot;quote&quot; &#39;single&#39;&lt;/script&gt; - AE Script Hub"',
    );
    expect(snippet).not.toContain('<script>');

    // Type "4" -> input stays "4", does NOT snap to 320
    const heightInput = findVNode(tree, (n) => n.type === 'input' && n.props.type === 'number');
    expect(heightInput).not.toBeNull();
    (heightInput!.props.onChange as (e: { target: { value: string } }) => void)({
      target: { value: '4' },
    });
    tree = h.render({ open: true, script: xssScript, onClose: vi.fn() });
    expect(findVNode(tree, (n) => n.type === 'input' && n.props.type === 'number')?.props.value).toBe('4');

    // Type "48" -> "480"
    (findVNode(tree, (n) => n.type === 'input' && n.props.type === 'number')!.props.onChange as (e: {
      target: { value: string };
    }) => void)({ target: { value: '480' } });
    tree = h.render({ open: true, script: xssScript, onClose: vi.fn() });
    expect(findVNode(tree, (n) => n.type === 'input' && n.props.type === 'number')?.props.value).toBe('480');
    expect(collectText(findVNode(tree, (n) => n.type === 'pre'))).toContain('height="480"');

    // Blur out-of-range value clamps to [320, 1200]
    (findVNode(tree, (n) => n.type === 'input' && n.props.type === 'number')!.props.onChange as (e: {
      target: { value: string };
    }) => void)({ target: { value: '100' } });
    tree = h.render({ open: true, script: xssScript, onClose: vi.fn() });
    (findVNode(tree, (n) => n.type === 'input' && n.props.type === 'number')!.props.onBlur as () => void)();
    tree = h.render({ open: true, script: xssScript, onClose: vi.fn() });
    expect(findVNode(tree, (n) => n.type === 'input' && n.props.type === 'number')?.props.value).toBe('320');

    h.unmount();
  });
});

describe('P2 #6 — EmbedView error banner & App route gating + virtual assets isolation', () => {
  it('EmbedView displays snapshot.error cleanly when embedded script throws or times out', async () => {
    vi.stubGlobal('window', { location: { search: '?view=comp' } });
    sandboxControl.runImpl = async () => ({
      uiRoot: null,
      comps: [],
      activeCompId: null,
      logs: [],
      executionMs: 120,
      isolationMode: 'iframe-worker-csp',
      error: 'ReferenceError: badLayer is not defined',
    });

    const h = createHarness(EmbedView);
    h.render({ scriptId: SAMPLE_SCRIPTS[0].id });
    await flushMicrotasks();
    const tree = h.render({ scriptId: SAMPLE_SCRIPTS[0].id });

    expect(collectText(tree)).toContain('ReferenceError: badLayer is not defined');

    h.unmount();
  });

  it('does NOT boot Studio sandbox or fetch /api/scripts on direct /admin or /vfx routes', async () => {
    for (const pathname of ['/admin', '/vfx']) {
      sandboxControl.constructorCount = 0;
      sandboxControl.runCalls = [];
      const fetchedUrls: string[] = [];

      vi.stubGlobal('window', {
        location: { pathname, origin: 'https://hub.example.com' },
        history: { pushState: vi.fn() },
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
      });
      vi.stubGlobal('localStorage', { getItem: () => null, setItem: vi.fn() });
      vi.stubGlobal('sessionStorage', makeFakeSessionStorage());
      vi.stubGlobal(
        'fetch',
        vi.fn(async (input: RequestInfo | URL) => {
          fetchedUrls.push(String(input));
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        }),
      );

      const h = createHarness(App);
      h.render({});
      await flushMicrotasks();
      h.render({});

      expect(sandboxControl.constructorCount).toBe(0);
      expect(sandboxControl.runCalls).toHaveLength(0);
      expect(fetchedUrls).not.toContain('/api/scripts');

      h.unmount();
    }
  });

  it('keeps bundled assets from Script A isolated from Script B and revokes replaced blob URLs', async () => {
    const revokedUrls: string[] = [];
    vi.stubGlobal('URL', {
      createObjectURL: vi.fn(),
      revokeObjectURL: vi.fn((u: string) => {
        revokedUrls.push(u);
      }),
    });

    const scriptA: ScriptDetail = {
      ...SAMPLE_SCRIPTS[0],
      id: 'script-a',
      title: 'Script A',
      filename: 'a.jsx',
      source: 'var a = 1;',
      isSample: false,
      files: [{ name: 'cover.png', role: 'asset', mimeType: 'image/png', byteSize: 120 }],
    };
    const scriptB: ScriptDetail = {
      ...SAMPLE_SCRIPTS[1],
      id: 'script-b',
      title: 'Script B',
      filename: 'b.jsx',
      source: 'var b = 2;',
      isSample: false,
      files: [],
    };

    bundleAssetsMock.loadBundledPreviewAssets.mockImplementation(async (script?: ScriptDetail) => {
      if (script?.id === 'script-a') {
        return {
          coverDataUrl: 'data:image/png;base64,SCRIPT_A_COVER',
          coverName: 'cover.png (包内自带)',
          lrcText: '[00:01.00] Script A lyrics',
          lrcName: 'a.lrc (包内自带)',
          videoUrl: '/api/scripts/script-a/files/fx.mp4',
          videoName: 'fx.mp4 (包内自带)',
          videos: {
            'fx.mp4': {
              url: '/api/scripts/script-a/files/fx.mp4',
              name: 'fx.mp4 (包内自带)',
              width: 1920,
              height: 1080,
              duration: 5,
            },
          },
        };
      }
      return {};
    });

    vi.stubGlobal('window', {
      location: { pathname: '/s/script-a', origin: 'https://hub.example.com' },
      history: { pushState: vi.fn() },
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });
    vi.stubGlobal('localStorage', { getItem: () => null, setItem: vi.fn() });
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url === '/api/scripts/script-a') {
          return new Response(JSON.stringify({ script: scriptA }), { status: 200 });
        }
        if (url === '/api/scripts/script-b') {
          return new Response(JSON.stringify({ script: scriptB }), { status: 200 });
        }
        if (url === '/api/scripts') {
          return new Response(JSON.stringify({ scripts: [scriptA, scriptB] }), { status: 200 });
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }),
    );

    const h = createHarness(App);
    let tree = h.render({});
    await flushMicrotasks();
    tree = h.render({});

    // Script A executed with its bundled cover/lrc/video
    const lastRunA = sandboxControl.runCalls[sandboxControl.runCalls.length - 1];
    expect(lastRunA.source).toBe('var a = 1;');
    expect(lastRunA.assets?.coverDataUrl).toBe('data:image/png;base64,SCRIPT_A_COVER');
    expect(lastRunA.assets?.lrcText).toBe('[00:01.00] Script A lyrics');

    // User picks a custom blob video #1, then replaces with blob video #2 -> blob #1 revoked and removed from videos
    const assetsBar1 = findVNode(tree, (n) => n.type === VirtualAssetsBar);
    expect(assetsBar1).not.toBeNull();
    (assetsBar1!.props.onChange as (patch: Partial<VirtualAssetsInput>) => void)({
      videoUrl: 'blob:local-v1',
      videoName: 'v1.mp4',
      videos: {
        'v1.mp4': { url: 'blob:local-v1', name: 'v1.mp4', width: 1280, height: 720, duration: 4 },
      },
    });
    tree = h.render({});

    const assetsBar2 = findVNode(tree, (n) => n.type === VirtualAssetsBar);
    (assetsBar2!.props.onChange as (patch: Partial<VirtualAssetsInput>) => void)({
      videoUrl: 'blob:local-v2',
      videoName: 'v2.mp4',
      videos: {
        'v2.mp4': { url: 'blob:local-v2', name: 'v2.mp4', width: 1280, height: 720, duration: 6 },
      },
    });
    tree = h.render({});

    expect(revokedUrls).toContain('blob:local-v1');
    const runAfterV2 = sandboxControl.runCalls[sandboxControl.runCalls.length - 1];
    expect(runAfterV2.assets?.videos?.['v1.mp4']).toBeUndefined();
    expect(runAfterV2.assets?.videos?.['v2.mp4']?.url).toBe('blob:local-v2');

    // Switch to Script B -> Script A's bundled cover/lrc/fx.mp4 MUST NOT leak into Script B
    const sidebar = findVNode(tree, (n) => n.type === ScriptSidebar);
    (sidebar!.props.onSelect as (id: string) => void)('script-b');
    await flushMicrotasks();
    tree = h.render({});

    const lastRunB = sandboxControl.runCalls[sandboxControl.runCalls.length - 1];
    expect(lastRunB.source).toBe('var b = 2;');
    expect(lastRunB.assets?.coverDataUrl).toBeUndefined();
    expect(lastRunB.assets?.lrcText).toBeUndefined();
    expect(lastRunB.assets?.videos?.['fx.mp4']).toBeUndefined();
    // User's custom video v2 still persists until reset/VFX swap
    expect(lastRunB.assets?.videoUrl).toBe('blob:local-v2');

    // Unmount revokes remaining owned blob URLs (blob:local-v2)
    h.unmount();
    expect(revokedUrls).toContain('blob:local-v2');
  });

  it('revokes owned blob video URLs when swapping in a VFX gallery clip', async () => {
    const revokedUrls: string[] = [];
    vi.stubGlobal('URL', {
      createObjectURL: vi.fn(),
      revokeObjectURL: vi.fn((u: string) => {
        revokedUrls.push(u);
      }),
    });
    vi.stubGlobal('window', {
      location: { pathname: '/', origin: 'https://hub.example.com' },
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

    // Add a local blob video first
    const bar = findVNode(tree, (n) => n.type === VirtualAssetsBar);
    (bar!.props.onChange as (patch: Partial<VirtualAssetsInput>) => void)({
      videoUrl: 'blob:user-vid',
      videoName: 'user.mp4',
      videos: {
        'user.mp4': { url: 'blob:user-vid', name: 'user.mp4', width: 1920, height: 1080, duration: 5 },
      },
    });
    tree = h.render({});

    // Switch to VFX gallery view and pick a clip
    const topBarBtn = findVNode(
      tree,
      (n) => typeof n.props.onSwitchView === 'function',
    );
    (topBarBtn!.props.onSwitchView as (v: 'studio' | 'vfx') => void)('vfx');
    tree = h.render({});

    const gallery = findVNode(tree, (n) => n.type === VfxGallery);
    expect(gallery).not.toBeNull();
    const clip: VfxClipRecord = {
      id: 'vfx-1',
      title: 'Starlight',
      description: '',
      author: 'tester',
      filename: 'starlight.mp4',
      mimeType: 'video/mp4',
      byteSize: 1024,
      durationSec: 4,
      width: 1920,
      height: 1080,
      blendHint: 'screen_add',
      tags: ['粒子星光'],
      hasPoster: true,
      status: 'published',
      downloadsCount: 0,
      likesCount: 0,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    (gallery!.props.onUseInSandbox as (c: VfxClipRecord) => void)(clip);
    tree = h.render({});
    await flushMicrotasks();

    expect(revokedUrls).toContain('blob:user-vid');
    const lastRun = sandboxControl.runCalls[sandboxControl.runCalls.length - 1];
    expect(lastRun.assets?.videoUrl).toBe('/api/vfx/vfx-1/video');
    expect(lastRun.assets?.videos?.['user.mp4']).toBeUndefined();

    h.unmount();
  });
});
