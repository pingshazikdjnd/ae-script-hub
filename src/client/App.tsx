import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Code2, Film, History, LayoutPanelLeft, MessageSquare, Terminal } from 'lucide-react';
import { SAMPLE_SCRIPTS } from '../shared/sample-scripts.ts';
import { scanScriptBundle } from '../shared/static-scanner.ts';
import type {
  SandboxSnapshot,
  ScriptDetail,
  ScriptRecord,
  SecurityClassification,
  UIEventPayload,
  VfxClipRecord,
  VirtualAssetsInput,
  VirtualVideoAssetMeta,
} from '../shared/types.ts';
import { AeSandboxClient } from './sandbox/sandbox-client.ts';
import { ScriptUIRenderer } from './components/ScriptUIRenderer.tsx';
import { CompViewport } from './components/CompViewport.tsx';
import { SecurityReportPanel } from './components/SecurityReportPanel.tsx';
import { UploadModal } from './components/UploadModal.tsx';
import { CodeEditor, type HighlightedLine, type JumpRequest } from './components/CodeEditor.tsx';
import { VirtualAssetsBar } from './components/VirtualAssetsBar.tsx';
import { AdminDashboard } from './components/AdminDashboard.tsx';
import {
  AuthorManageModal,
  getLocalManageToken,
  saveLocalManageToken,
} from './components/AuthorManageModal.tsx';
import { EmbedCodeModal } from './components/EmbedCodeModal.tsx';
import { EmbedView } from './components/EmbedView.tsx';
import { FeedbackPanel } from './components/FeedbackPanel.tsx';
import { VersionsPanel } from './components/VersionsPanel.tsx';
import { VfxGallery } from './components/VfxGallery.tsx';
import {
  ScriptSidebar,
  TierIcon,
  type SidebarFilter,
  type SidebarSort,
} from './components/ScriptSidebar.tsx';
import { InstallGuideModal } from './components/InstallGuideModal.tsx';
import {
  ManageTokenBanner,
  ScriptActionHeader,
  StudioTopBar,
  type HealthStatus,
} from './components/StudioHeader.tsx';
import {
  getTier,
  loadBundledPreviewAssets,
  parseEmbedIdFromPath,
  parseScriptIdFromPath,
} from './utils/bundle-assets.ts';

type InspectorTab = 'code' | 'security' | 'versions' | 'feedback' | 'console';

function mergeVirtualAssets(
  bundled: VirtualAssetsInput,
  user: VirtualAssetsInput,
): VirtualAssetsInput {
  const merged: VirtualAssetsInput = { ...bundled };
  if (user.coverDataUrl) {
    merged.coverDataUrl = user.coverDataUrl;
    merged.coverName = user.coverName;
    merged.coverWidth = user.coverWidth;
    merged.coverHeight = user.coverHeight;
  }
  if (user.lrcText) {
    merged.lrcText = user.lrcText;
    merged.lrcName = user.lrcName;
  }
  if (user.audioName) {
    merged.audioName = user.audioName;
    merged.audioDuration = user.audioDuration;
  }
  if (user.videoUrl) {
    merged.videoUrl = user.videoUrl;
    merged.videoName = user.videoName;
    merged.videoWidth = user.videoWidth;
    merged.videoHeight = user.videoHeight;
    merged.videoDuration = user.videoDuration;
  }
  if (bundled.videos || user.videos) {
    merged.videos = {
      ...(bundled.videos ?? {}),
      ...(user.videos ?? {}),
    };
  }
  return merged;
}

export const App: React.FC = () => {
  const [scripts, setScripts] = useState<ScriptRecord[]>(
    SAMPLE_SCRIPTS.map(({ source: _s, ...rest }) => rest),
  );
  const [selectedId, setSelectedId] = useState<string>(SAMPLE_SCRIPTS[0].id);
  const [activeScript, setActiveScript] = useState<ScriptDetail>(SAMPLE_SCRIPTS[0]);
  const [editorSource, setEditorSource] = useState<string>(SAMPLE_SCRIPTS[0].source);
  const [activeCodeFile, setActiveCodeFile] = useState<string>(SAMPLE_SCRIPTS[0].filename);
  const [isDirty, setIsDirty] = useState(false);

  const [snapshot, setSnapshot] = useState<SandboxSnapshot | null>(null);
  const [running, setRunning] = useState(false);
  const [reauditing, setReauditing] = useState(false);
  const [reauditError, setReauditError] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>('code');
  const [searchQuery, setSearchQuery] = useState('');
  const [sidebarFilter, setSidebarFilter] = useState<SidebarFilter>('all');
  const [sidebarSort, setSidebarSort] = useState<SidebarSort>('newest');
  const [uploadOpen, setUploadOpen] = useState(false);
  const [authorManageOpen, setAuthorManageOpen] = useState(false);
  const [installGuideOpen, setInstallGuideOpen] = useState(false);
  const [embedModalOpen, setEmbedModalOpen] = useState(false);
  const [likedIds, setLikedIds] = useState<Record<string, boolean>>(() => {
    try {
      return JSON.parse(localStorage.getItem('aesh_liked_ids') || '{}') as Record<string, boolean>;
    } catch {
      return {};
    }
  });
  const [isAdminRoute, setIsAdminRoute] = useState<boolean>(
    () => typeof window !== 'undefined' && window.location.pathname === '/admin',
  );
  const [isVfxRoute, setIsVfxRoute] = useState<boolean>(
    () => typeof window !== 'undefined' && window.location.pathname === '/vfx',
  );
  const [embedScriptId, setEmbedScriptId] = useState<string | null>(() =>
    typeof window !== 'undefined' ? parseEmbedIdFromPath(window.location.pathname) : null,
  );
  const [turnstileSiteKey, setTurnstileSiteKey] = useState('');
  const [freshManageToken, setFreshManageToken] = useState<{
    scriptId: string;
    title: string;
    token: string;
  } | null>(null);
  const [copiedToken, setCopiedToken] = useState(false);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [jumpRequest, setJumpRequest] = useState<JumpRequest | null>(null);
  const [copiedLink, setCopiedLink] = useState(false);

  const [userAssets, setUserAssets] = useState<VirtualAssetsInput>({});
  const [bundledAssets, setBundledAssets] = useState<VirtualAssetsInput>({});
  const [audioObjectUrl, setAudioObjectUrl] = useState<string | null>(null);
  const userAssetsRef = useRef<VirtualAssetsInput>({});
  userAssetsRef.current = userAssets;
  const bundledAssetsRef = useRef<VirtualAssetsInput>({});
  bundledAssetsRef.current = bundledAssets;
  const effectiveVirtualAssets = useMemo(
    () => mergeVirtualAssets(bundledAssets, userAssets),
    [bundledAssets, userAssets],
  );
  const effectiveVirtualAssetsRef = useRef<VirtualAssetsInput>(effectiveVirtualAssets);
  effectiveVirtualAssetsRef.current = effectiveVirtualAssets;
  const ownedBlobUrlsRef = useRef<Set<string>>(new Set());
  const audioObjectUrlRef = useRef<string | null>(null);
  audioObjectUrlRef.current = audioObjectUrl;

  const isStudioActive = !embedScriptId && !isAdminRoute && !isVfxRoute;
  const isStudioActiveRef = useRef(isStudioActive);
  isStudioActiveRef.current = isStudioActive;
  const editorSourceRef = useRef(editorSource);
  editorSourceRef.current = editorSource;
  const pendingOpenScriptIdRef = useRef<string | null>(null);

  const sandboxRef = useRef<AeSandboxClient | null>(null);
  const mountedRef = useRef(true);
  const activeScriptIdRef = useRef<string>(SAMPLE_SCRIPTS[0].id);
  const reauditSeqRef = useRef(0);
  const loadSeqRef = useRef(0);
  const loadAbortRef = useRef<AbortController | null>(null);
  const sandboxRunEpochRef = useRef(0);
  const runSeqRef = useRef(0);
  const lastAppliedSeqRef = useRef(0);
  const hasSnapshotRef = useRef(false);

  const revokeOwnedVideoBlobs = useCallback((keepUrls?: Set<string>): Set<string> => {
    const revoked = new Set<string>();
    for (const url of Array.from(ownedBlobUrlsRef.current)) {
      if (!keepUrls || !keepUrls.has(url)) {
        URL.revokeObjectURL(url);
        ownedBlobUrlsRef.current.delete(url);
        revoked.add(url);
      }
    }
    return revoked;
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      loadAbortRef.current?.abort();
      loadAbortRef.current = null;
      for (const url of Array.from(ownedBlobUrlsRef.current)) {
        URL.revokeObjectURL(url);
      }
      ownedBlobUrlsRef.current.clear();
      if (audioObjectUrlRef.current) {
        URL.revokeObjectURL(audioObjectUrlRef.current);
        audioObjectUrlRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    if (!isStudioActive) return;
    const client = new AeSandboxClient();
    sandboxRef.current = client;
    return () => {
      sandboxRunEpochRef.current++;
      client.dispose();
      sandboxRef.current = null;
    };
  }, [isStudioActive]);

  const fetchScriptsList = useCallback(async () => {
    try {
      const res = await fetch('/api/scripts');
      if (!res.ok) return;
      const data = (await res.json().catch(() => ({}))) as { scripts?: ScriptRecord[] };
      if (Array.isArray(data.scripts) && data.scripts.length > 0) setScripts(data.scripts);
    } catch {
      // Keep built-in samples if API is unavailable
    }
  }, []);

  useEffect(() => {
    if (!isStudioActive) return;
    void fetchScriptsList();
  }, [isStudioActive, fetchScriptsList]);

  useEffect(() => {
    if (embedScriptId || isAdminRoute) return;
    fetch('/api/health')
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d) setHealth(d as HealthStatus);
      })
      .catch(() => {});
    fetch('/api/config')
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        const cfg = d as { turnstileSiteKey?: string } | null;
        if (cfg?.turnstileSiteKey) setTurnstileSiteKey(cfg.turnstileSiteKey);
      })
      .catch(() => {});
  }, [embedScriptId, isAdminRoute]);

  const executeSource = useCallback(async (source: string, assetsOverride?: VirtualAssetsInput) => {
    if (!sandboxRef.current) return;
    const runEpoch = ++sandboxRunEpochRef.current;
    const runSeq = ++runSeqRef.current;
    setRunning(true);
    try {
      const snap = await sandboxRef.current.run(
        source,
        assetsOverride ?? effectiveVirtualAssetsRef.current,
      );
      if (!mountedRef.current || snap.cancelled) return;
      const isTerminalSessionError =
        Boolean(snap.error) &&
        runEpoch === sandboxRunEpochRef.current &&
        runSeq > lastAppliedSeqRef.current;
      if (runSeq !== runSeqRef.current && !isTerminalSessionError) return;
      lastAppliedSeqRef.current = runSeq;
      hasSnapshotRef.current = true;
      setSnapshot(snap);
      if (isTerminalSessionError) {
        setRunning(false);
      }
    } finally {
      if (mountedRef.current && runSeq === runSeqRef.current) {
        setRunning(false);
      }
    }
  }, []);

  const loadScriptById = useCallback(
    async (id: string, syncUrl = true) => {
      const seq = ++loadSeqRef.current;
      loadAbortRef.current?.abort();
      loadAbortRef.current = null;

      reauditSeqRef.current++;
      setReauditing(false);
      setSelectedId(id);
      setReauditError(null);
      setLoadError(null);
      if (syncUrl && typeof window !== 'undefined') {
        const targetPath = `/s/${encodeURIComponent(id)}`;
        if (window.location.pathname !== targetPath) {
          window.history.pushState(null, '', targetPath);
        }
      }

      const localSample = SAMPLE_SCRIPTS.find((s) => s.id === id);
      if (localSample) {
        activeScriptIdRef.current = localSample.id;
        bundledAssetsRef.current = {};
        setBundledAssets({});
        const nextEffective = mergeVirtualAssets({}, userAssetsRef.current);
        effectiveVirtualAssetsRef.current = nextEffective;
        setActiveScript(localSample);
        setEditorSource(localSample.source);
        editorSourceRef.current = localSample.source;
        setActiveCodeFile(localSample.filename);
        setIsDirty(false);
        void executeSource(localSample.source, nextEffective);
        return;
      }

      const controller = new AbortController();
      loadAbortRef.current = controller;

      try {
        const res = await fetch(`/api/scripts/${encodeURIComponent(id)}`, {
          signal: controller.signal,
        });
        if (!mountedRef.current || seq !== loadSeqRef.current) return;
        if (!res.ok) {
          const errBody = (await res.json().catch(() => ({}))) as { error?: string };
          if (!mountedRef.current || seq !== loadSeqRef.current) return;
          setLoadError(
            res.status === 404
              ? '请求的脚本不存在或已被下架，已为您回退至默认示例脚本。'
              : errBody.error || `加载脚本失败 (${res.status})`,
          );
          if (!hasSnapshotRef.current) {
            const fallback =
              SAMPLE_SCRIPTS.find((s) => s.id === activeScriptIdRef.current) ?? SAMPLE_SCRIPTS[0];
            activeScriptIdRef.current = fallback.id;
            bundledAssetsRef.current = {};
            setBundledAssets({});
            const nextEffective = mergeVirtualAssets({}, userAssetsRef.current);
            effectiveVirtualAssetsRef.current = nextEffective;
            setSelectedId(fallback.id);
            setActiveScript(fallback);
            setEditorSource(fallback.source);
            editorSourceRef.current = fallback.source;
            setActiveCodeFile(fallback.filename);
            setIsDirty(false);
            void executeSource(fallback.source, nextEffective);
          } else {
            setSelectedId(activeScriptIdRef.current);
          }
          return;
        }
        const data = (await res.json().catch(() => ({}))) as { script?: ScriptDetail };
        if (!mountedRef.current || seq !== loadSeqRef.current) return;
        if (!data.script) {
          setLoadError('脚本响应数据无效，请稍后重试。');
          setSelectedId(activeScriptIdRef.current);
          return;
        }
        activeScriptIdRef.current = data.script.id;
        bundledAssetsRef.current = {};
        setBundledAssets({});
        setActiveScript(data.script);
        setEditorSource(data.script.source);
        editorSourceRef.current = data.script.source;
        setActiveCodeFile(data.script.filename);
        setIsDirty(false);

        const bundled = await loadBundledPreviewAssets(data.script);
        if (!mountedRef.current || seq !== loadSeqRef.current) return;
        bundledAssetsRef.current = bundled;
        setBundledAssets(bundled);
        const mergedAssets = mergeVirtualAssets(bundled, userAssetsRef.current);
        effectiveVirtualAssetsRef.current = mergedAssets;
        void executeSource(data.script.source, mergedAssets);
      } catch (err) {
        if (
          controller.signal.aborted ||
          (err instanceof Error && err.name === 'AbortError') ||
          !mountedRef.current ||
          seq !== loadSeqRef.current
        ) {
          return;
        }
        setLoadError('加载脚本时发生网络异常，请稍后重试。');
        if (!hasSnapshotRef.current) {
          const fallback =
            SAMPLE_SCRIPTS.find((s) => s.id === activeScriptIdRef.current) ?? SAMPLE_SCRIPTS[0];
          activeScriptIdRef.current = fallback.id;
          bundledAssetsRef.current = {};
          setBundledAssets({});
          const nextEffective = mergeVirtualAssets({}, userAssetsRef.current);
          effectiveVirtualAssetsRef.current = nextEffective;
          setSelectedId(fallback.id);
          setActiveScript(fallback);
          setEditorSource(fallback.source);
          editorSourceRef.current = fallback.source;
          setActiveCodeFile(fallback.filename);
          setIsDirty(false);
          void executeSource(fallback.source, nextEffective);
        } else {
          setSelectedId(activeScriptIdRef.current);
        }
      } finally {
        if (loadAbortRef.current === controller) {
          loadAbortRef.current = null;
        }
      }
    },
    [executeSource],
  );

  useEffect(() => {
    if (!isStudioActive) return;
    const pendingId = pendingOpenScriptIdRef.current;
    pendingOpenScriptIdRef.current = null;
    if (pendingId) {
      void loadScriptById(pendingId, false);
      return;
    }
    const deepId = parseScriptIdFromPath(window.location.pathname);
    if (deepId && (deepId !== activeScriptIdRef.current || !hasSnapshotRef.current)) {
      void loadScriptById(deepId, false);
    } else {
      void executeSource(editorSourceRef.current, effectiveVirtualAssetsRef.current);
    }
  }, [isStudioActive, executeSource, loadScriptById]);

  useEffect(() => {
    const onPopState = () => {
      const emId = parseEmbedIdFromPath(window.location.pathname);
      setEmbedScriptId(emId);
      if (emId) return;
      if (window.location.pathname === '/admin') {
        setIsAdminRoute(true);
        setIsVfxRoute(false);
        return;
      }
      setIsAdminRoute(false);
      if (window.location.pathname === '/vfx') {
        setIsVfxRoute(true);
        return;
      }
      setIsVfxRoute(false);
      if (isStudioActiveRef.current) {
        const id = parseScriptIdFromPath(window.location.pathname);
        void loadScriptById(id || SAMPLE_SCRIPTS[0].id, false);
      }
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, [loadScriptById]);

  useEffect(() => {
    if (activeScript.status !== 'auditing' || activeScript.isSample) return;
    let disposed = false;
    const targetId = activeScript.id;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | null = null;

    const scheduleNext = () => {
      if (disposed) return;
      timer = setTimeout(async () => {
        try {
          const res = await fetch(`/api/scripts/${encodeURIComponent(targetId)}`, {
            signal: controller.signal,
          });
          if (disposed || activeScriptIdRef.current !== targetId) return;
          if (res.status === 404 || res.status === 410) {
            setReauditError('该脚本已被下架或删除，已停止审核状态轮询。');
            void fetchScriptsList();
            return;
          }
          if (!res.ok) {
            scheduleNext();
            return;
          }
          const data = (await res.json()) as { script: ScriptDetail };
          if (disposed || activeScriptIdRef.current !== targetId) return;
          if (data.script.status !== 'auditing') {
            activeScriptIdRef.current = data.script.id;
            setActiveScript(data.script);
            void fetchScriptsList();
            return;
          }
        } catch {
          if (disposed) return;
        }
        scheduleNext();
      }, 1500);
    };

    scheduleNext();
    return () => {
      disposed = true;
      if (timer !== null) clearTimeout(timer);
      controller.abort();
    };
  }, [activeScript.id, activeScript.status, activeScript.isSample, fetchScriptsList]);

  const handleUiEvent = useCallback(async (event: UIEventPayload) => {
    if (!sandboxRef.current) return;
    const runEpoch = sandboxRunEpochRef.current;
    const runSeq = ++runSeqRef.current;
    try {
      const snap = await sandboxRef.current.sendUiEvent(event);
      if (!mountedRef.current || snap.cancelled) return;
      const isTerminalSessionError =
        Boolean(snap.error) &&
        runEpoch === sandboxRunEpochRef.current &&
        runSeq > lastAppliedSeqRef.current;
      if (runSeq !== runSeqRef.current && !isTerminalSessionError) return;
      lastAppliedSeqRef.current = runSeq;
      hasSnapshotRef.current = true;
      setSnapshot(snap);
      if (isTerminalSessionError) {
        setRunning(false);
      }
    } finally {
      if (mountedRef.current && runSeq === runSeqRef.current) {
        setRunning(false);
      }
    }
  }, []);

  const handleReaudit = useCallback(async () => {
    if (activeScript.isSample) return;
    const targetId = activeScript.id;
    const seq = ++reauditSeqRef.current;
    setReauditing(true);
    setReauditError(null);
    try {
      const token = getLocalManageToken(targetId);
      let adminKey = '';
      try {
        adminKey = sessionStorage.getItem('aesh_admin_key')?.trim() || '';
      } catch {
        adminKey = '';
      }
      const headers: Record<string, string> = {};
      if (token) headers['X-Manage-Token'] = token;
      if (adminKey) headers['X-Admin-Key'] = adminKey;

      const res = await fetch(`/api/scripts/${encodeURIComponent(targetId)}/reaudit`, {
        method: 'POST',
        headers,
      });
      if (
        !mountedRef.current ||
        seq !== reauditSeqRef.current ||
        activeScriptIdRef.current !== targetId
      ) {
        return;
      }

      if (res.ok) {
        const data = (await res.json()) as { script: ScriptDetail };
        if (
          !mountedRef.current ||
          seq !== reauditSeqRef.current ||
          activeScriptIdRef.current !== targetId
        ) {
          return;
        }
        setActiveScript(data.script);
        void fetchScriptsList();
      } else {
        const errBody = (await res.json().catch(() => ({}))) as { error?: string };
        if (
          !mountedRef.current ||
          seq !== reauditSeqRef.current ||
          activeScriptIdRef.current !== targetId
        ) {
          return;
        }
        if (res.status === 401 || res.status === 403) {
          setReauditError(
            errBody.error
              ? `${errBody.error}${res.status === 401 ? '（请在「作者管理」中保存口令后再试）' : ''}`
              : '重新审毒需要管理员权限或本脚本作者管理口令（请在「作者管理」中保存口令后再试）。',
          );
        } else if (res.status === 429) {
          setReauditError(errBody.error || '重新审毒操作过于频繁，请稍后再试。');
        } else if (res.status === 409) {
          setReauditError(errBody.error || '审计期间脚本已更新，请刷新后重试。');
        } else {
          setReauditError(errBody.error || `重新审毒失败 (${res.status})`);
        }
      }
    } catch {
      if (
        mountedRef.current &&
        seq === reauditSeqRef.current &&
        activeScriptIdRef.current === targetId
      ) {
        setReauditError('重新审毒请求网络异常，请稍后重试。');
      }
    } finally {
      if (mountedRef.current && seq === reauditSeqRef.current) {
        setReauditing(false);
      }
    }
  }, [activeScript.id, activeScript.isSample, fetchScriptsList]);

  const liveStaticReport = useMemo(() => {
    if (!isDirty) return activeScript.staticReport;
    const companions = Object.entries(activeScript.companionSources ?? {}).map(([name, source]) => ({
      name,
      source,
    }));
    return scanScriptBundle(editorSource, activeScript.filename, companions);
  }, [isDirty, editorSource, activeScript]);

  const activeTier: SecurityClassification = isDirty
    ? liveStaticReport.classification
    : getTier(activeScript);

  const filteredScripts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const list = scripts.filter((s) => {
      if (q) {
        const hit =
          s.title.toLowerCase().includes(q) ||
          s.filename.toLowerCase().includes(q) ||
          s.tags.some((t) => t.toLowerCase().includes(q));
        if (!hit) return false;
      }
      if (sidebarFilter === 'safe') return getTier(s) === 'safe';
      if (sidebarFilter === 'privileged') return getTier(s) === 'privileged';
      if (sidebarFilter === 'ui') return s.hasScriptUI;
      if (sidebarFilter === 'comp') return s.hasCompPreview;
      if (sidebarFilter === 'bundle') return (s.files?.length ?? 1) > 1;
      return true;
    });

    if (sidebarSort === 'downloads') {
      return [...list].sort((a, b) => (b.downloadsCount ?? 0) - (a.downloadsCount ?? 0));
    }
    if (sidebarSort === 'likes') {
      return [...list].sort((a, b) => (b.likesCount ?? 0) - (a.likesCount ?? 0));
    }
    return list;
  }, [scripts, searchQuery, sidebarFilter, sidebarSort]);

  const handleLikeScript = useCallback(async () => {
    const id = activeScript.id;
    try {
      const res = await fetch(`/api/scripts/${encodeURIComponent(id)}/like`, { method: 'POST' });
      if (!res.ok) return;
      const data = (await res.json()) as { likesCount: number };
      setActiveScript((prev) => (prev.id === id ? { ...prev, likesCount: data.likesCount } : prev));
      setScripts((prev) =>
        prev.map((s) => (s.id === id ? { ...s, likesCount: data.likesCount } : s)),
      );
      setLikedIds((prev) => {
        const next = { ...prev, [id]: true };
        try {
          localStorage.setItem('aesh_liked_ids', JSON.stringify(next));
        } catch {
          // Ignore storage error
        }
        return next;
      });
    } catch {
      // Ignore transient network errors
    }
  }, [activeScript.id]);

  const handleUploaded = async (created: ScriptDetail, manageToken?: string) => {
    const seq = ++loadSeqRef.current;
    loadAbortRef.current?.abort();
    loadAbortRef.current = null;
    reauditSeqRef.current++;
    setReauditing(false);
    setScripts((prev) => [created, ...prev.filter((x) => x.id !== created.id)]);
    setSelectedId(created.id);
    activeScriptIdRef.current = created.id;
    setActiveScript(created);
    setEditorSource(created.source);
    editorSourceRef.current = created.source;
    setActiveCodeFile(created.filename);
    setIsDirty(false);
    setReauditError(null);
    setLoadError(null);
    setInspectorTab('security');
    bundledAssetsRef.current = {};
    setBundledAssets({});
    if (manageToken) {
      saveLocalManageToken(created.id, manageToken);
      setFreshManageToken({ scriptId: created.id, title: created.title, token: manageToken });
      setCopiedToken(false);
    }
    window.history.pushState(null, '', `/s/${encodeURIComponent(created.id)}`);
    const bundled = await loadBundledPreviewAssets(created);
    if (!mountedRef.current || seq !== loadSeqRef.current) return;
    bundledAssetsRef.current = bundled;
    setBundledAssets(bundled);
    const mergedAssets = mergeVirtualAssets(bundled, userAssetsRef.current);
    effectiveVirtualAssetsRef.current = mergedAssets;
    void executeSource(created.source, mergedAssets);
  };

  const handleAuthorUpdated = (updated: ScriptDetail) => {
    setScripts((prev) => prev.map((s) => (s.id === updated.id ? { ...s, ...updated } : s)));
    if (activeScriptIdRef.current !== updated.id) return;
    reauditSeqRef.current++;
    setReauditing(false);
    setReauditError(null);
    setActiveScript(updated);
    setEditorSource(updated.source);
    setIsDirty(false);
    void executeSource(updated.source);
  };

  const handleAuthorDeleted = (deletedId: string) => {
    setScripts((prev) => prev.filter((s) => s.id !== deletedId));
    setFreshManageToken((prev) => (prev?.scriptId === deletedId ? null : prev));
    void loadScriptById(SAMPLE_SCRIPTS[0].id, true);
  };

  const handleCopyShareLink = async () => {
    const shareUrl = `${window.location.origin}/s/${encodeURIComponent(activeScript.id)}`;
    try {
      await navigator.clipboard.writeText(shareUrl);
      setCopiedLink(true);
      setTimeout(() => setCopiedLink(false), 1800);
    } catch {
      window.prompt('复制此分享链接：', shareUrl);
    }
  };

  const handleJumpToLine = useCallback(
    (file: string | undefined, line: number) => {
      if (file && file !== activeScript.filename && activeScript.companionSources?.[file]) {
        setActiveCodeFile(file);
      } else {
        setActiveCodeFile(activeScript.filename);
      }
      setInspectorTab('code');
      setJumpRequest({ line, nonce: Date.now() });
    },
    [activeScript.filename, activeScript.companionSources],
  );

  const handleVirtualAssetsChange = (
    patch: Partial<VirtualAssetsInput>,
    nextAudioUrl?: string | null,
  ) => {
    const prev = userAssetsRef.current;
    const nextUser: VirtualAssetsInput = { ...prev, ...patch };

    if (patch.videoUrl !== undefined || patch.videos !== undefined) {
      const keepBlobs = new Set<string>();
      if (patch.videoUrl?.startsWith('blob:')) keepBlobs.add(patch.videoUrl);
      if (patch.videos) {
        for (const v of Object.values(patch.videos)) {
          if (v.url.startsWith('blob:')) keepBlobs.add(v.url);
        }
      }
      for (const u of keepBlobs) ownedBlobUrlsRef.current.add(u);
      const revoked = revokeOwnedVideoBlobs(keepBlobs);
      const nextVideos: Record<string, VirtualVideoAssetMeta> = {};
      for (const [k, v] of Object.entries(prev.videos ?? {})) {
        if (!revoked.has(v.url)) nextVideos[k] = v;
      }
      for (const [k, v] of Object.entries(patch.videos ?? {})) {
        if (!revoked.has(v.url)) nextVideos[k] = v;
      }
      nextUser.videos = Object.keys(nextVideos).length > 0 ? nextVideos : undefined;
    }

    userAssetsRef.current = nextUser;
    setUserAssets(nextUser);
    const nextEffective = mergeVirtualAssets(bundledAssetsRef.current, nextUser);
    effectiveVirtualAssetsRef.current = nextEffective;

    if (nextAudioUrl !== undefined) {
      if (audioObjectUrlRef.current && audioObjectUrlRef.current !== nextAudioUrl) {
        URL.revokeObjectURL(audioObjectUrlRef.current);
      }
      audioObjectUrlRef.current = nextAudioUrl;
      setAudioObjectUrl(nextAudioUrl);
    }
    void executeSource(editorSource, nextEffective);
  };

  const handleVirtualAssetsReset = () => {
    revokeOwnedVideoBlobs();
    userAssetsRef.current = {};
    setUserAssets({});
    if (audioObjectUrlRef.current) {
      URL.revokeObjectURL(audioObjectUrlRef.current);
      audioObjectUrlRef.current = null;
    }
    setAudioObjectUrl(null);
    const nextEffective = mergeVirtualAssets(bundledAssetsRef.current, {});
    effectiveVirtualAssetsRef.current = nextEffective;
    void executeSource(editorSource, nextEffective);
  };

  const handleUseVfxInSandbox = (clip: VfxClipRecord) => {
    const videoUrl = `/api/vfx/${encodeURIComponent(clip.id)}/video`;
    const revoked = revokeOwnedVideoBlobs();
    const prev = userAssetsRef.current;
    const nextVideos: Record<string, VirtualVideoAssetMeta> = {};
    for (const [k, v] of Object.entries(prev.videos ?? {})) {
      if (!revoked.has(v.url)) nextVideos[k] = v;
    }
    nextVideos[clip.filename] = {
      url: videoUrl,
      name: clip.title,
      width: clip.width,
      height: clip.height,
      duration: clip.durationSec,
    };
    const nextUser: VirtualAssetsInput = {
      ...prev,
      videoUrl,
      videoName: `${clip.title} (短片库)`,
      videoWidth: clip.width,
      videoHeight: clip.height,
      videoDuration: clip.durationSec,
      videos: nextVideos,
    };
    userAssetsRef.current = nextUser;
    setUserAssets(nextUser);
    const nextEffective = mergeVirtualAssets(bundledAssetsRef.current, nextUser);
    effectiveVirtualAssetsRef.current = nextEffective;
    window.history.pushState(null, '', `/s/${encodeURIComponent(activeScript.id)}`);
    if (isVfxRoute) {
      setIsVfxRoute(false);
    } else {
      void executeSource(editorSource, nextEffective);
    }
  };

  const highlightedLinesForActiveFile = useMemo<HighlightedLine[]>(() => {
    return liveStaticReport.findings
      .filter((f) => (!f.file && activeCodeFile === activeScript.filename) || f.file === activeCodeFile)
      .map((f) => ({ line: f.line, severity: f.severity }));
  }, [liveStaticReport.findings, activeCodeFile, activeScript.filename]);

  const bundleFiles = activeScript.files ?? [];
  const isMultiFileBundle = bundleFiles.length > 1;
  const companionCodeNames = Object.keys(activeScript.companionSources ?? {});
  const isViewingEntryFile = activeCodeFile === activeScript.filename;

  if (embedScriptId) {
    return <EmbedView scriptId={embedScriptId} />;
  }

  if (isAdminRoute) {
    return (
      <AdminDashboard
        onBackToStudio={(openScriptId) => {
          if (openScriptId) {
            pendingOpenScriptIdRef.current = openScriptId;
          }
          if (typeof window !== 'undefined') {
            const nextPath = openScriptId
              ? `/s/${encodeURIComponent(openScriptId)}`
              : hasSnapshotRef.current
                ? `/s/${encodeURIComponent(activeScript.id)}`
                : '/';
            window.history.pushState(null, '', nextPath);
          }
          setIsAdminRoute(false);
        }}
      />
    );
  }

  return (
    <div className="min-h-screen flex flex-col bg-[#131317] text-[#e5e5ec]">
      <StudioTopBar
        health={health}
        activeView={isVfxRoute ? 'vfx' : 'studio'}
        onSwitchView={(view) => {
          if (view === 'vfx') {
            setIsVfxRoute(true);
            window.history.pushState(null, '', '/vfx');
          } else {
            setIsVfxRoute(false);
            window.history.pushState(null, '', `/s/${encodeURIComponent(activeScript.id)}`);
          }
        }}
        onOpenAdmin={() => {
          window.history.pushState(null, '', '/admin');
          setIsVfxRoute(false);
          setIsAdminRoute(true);
        }}
        onOpenUpload={() => setUploadOpen(true)}
      />

      {isVfxRoute ? (
        <VfxGallery
          turnstileSiteKey={turnstileSiteKey}
          onUseInSandbox={handleUseVfxInSandbox}
        />
      ) : (
      <div className="flex-1 flex flex-col lg:flex-row min-h-0">
        <ScriptSidebar
          scripts={filteredScripts}
          selectedId={selectedId}
          searchQuery={searchQuery}
          filter={sidebarFilter}
          sortBy={sidebarSort}
          onSearchChange={setSearchQuery}
          onFilterChange={setSidebarFilter}
          onSortChange={setSidebarSort}
          onSelect={(id) => void loadScriptById(id)}
        />

        <main className="flex-1 flex flex-col min-w-0 p-4 gap-4 overflow-y-auto">
          {freshManageToken && (
            <ManageTokenBanner
              title={freshManageToken.title}
              token={freshManageToken.token}
              copied={copiedToken}
              onCopy={async () => {
                await navigator.clipboard.writeText(freshManageToken.token).catch(() => {});
                setCopiedToken(true);
                setTimeout(() => setCopiedToken(false), 1800);
              }}
              onDismiss={() => setFreshManageToken(null)}
            />
          )}

          {loadError && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300 flex items-center justify-between gap-2">
              <span>{loadError}</span>
              <button
                type="button"
                onClick={() => setLoadError(null)}
                className="text-rose-200/80 hover:text-rose-100 underline shrink-0 cursor-pointer"
              >
                关闭
              </button>
            </div>
          )}

          <ScriptActionHeader
            script={activeScript}
            activeTier={activeTier}
            fileCount={bundleFiles.length}
            running={running}
            copiedLink={copiedLink}
            liked={Boolean(likedIds[activeScript.id])}
            onLike={() => void handleLikeScript()}
            onOpenInstallGuide={() => setInstallGuideOpen(true)}
            onOpenAuthorManage={() => setAuthorManageOpen(true)}
            onOpenEmbedModal={() => setEmbedModalOpen(true)}
            onCopyShareLink={() => void handleCopyShareLink()}
            onRunSandbox={() => void executeSource(editorSource)}
          />

          {/* Dual Live Preview Row */}
          <section className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            <div className="xl:col-span-5 rounded-xl border border-[#282833] bg-[#18181f] p-4 flex flex-col gap-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2 text-xs font-semibold text-[#e6e6ee]">
                  <LayoutPanelLeft className="w-4 h-4 text-[#6691ff]" />
                  <span>ScriptUI 交互面板预览</span>
                </div>
                <span className="text-[10px] text-[#7c7c8e]">点击按钮/滑块可实时联动右侧合成</span>
              </div>
              <div className="flex-1 flex items-start">
                <ScriptUIRenderer root={snapshot?.uiRoot ?? null} onEvent={handleUiEvent} />
              </div>
              {snapshot?.error && (
                <div className="rounded border border-rose-500/35 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-300 font-mono">
                  {snapshot.error}
                </div>
              )}
            </div>

            <div className="xl:col-span-7 rounded-xl border border-[#282833] bg-[#18181f] p-4 flex flex-col gap-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2 text-xs font-semibold text-[#e6e6ee]">
                  <Film className="w-4 h-4 text-emerald-400" />
                  <span>AE 合成画布与时间轴模拟</span>
                </div>
                {snapshot && (
                  <span className="text-[10px] font-mono text-[#7c7c8e]">
                    {snapshot.isolationMode === 'iframe-worker-csp' ? 'Null-Origin Iframe + CSP · ' : ''}
                    {snapshot.executionMs}ms · {snapshot.comps.length} Comp
                  </span>
                )}
              </div>
              <VirtualAssetsBar
                assets={effectiveVirtualAssets}
                hasCustom={Boolean(
                  userAssets.coverDataUrl ||
                    userAssets.lrcText ||
                    userAssets.audioName ||
                    userAssets.videoUrl,
                )}
                onChange={handleVirtualAssetsChange}
                onReset={handleVirtualAssetsReset}
              />
              <CompViewport
                comps={snapshot?.comps ?? []}
                activeCompId={snapshot?.activeCompId ?? null}
                audioObjectUrl={audioObjectUrl}
              />
            </div>
          </section>

          {/* Bottom Tabbed Inspector */}
          <section className="rounded-xl border border-[#282833] bg-[#18181f] overflow-hidden flex flex-col">
            <div className="flex items-center justify-between border-b border-[#272731] bg-[#15151b] px-3">
              <div className="flex items-center">
                <button
                  type="button"
                  onClick={() => setInspectorTab('code')}
                  className={`inline-flex items-center gap-1.5 px-3 py-2.5 text-xs font-medium border-b-2 transition-colors cursor-pointer ${
                    inspectorTab === 'code'
                      ? 'border-[#4f7cff] text-white'
                      : 'border-transparent text-[#8a8a9e] hover:text-[#d4d4e0]'
                  }`}
                >
                  <Code2 className="w-3.5 h-3.5" />
                  脚本源码{isMultiFileBundle ? ` (${bundleFiles.length}文件)` : ''}
                  {isDirty ? ' *' : ''}
                </button>
                <button
                  type="button"
                  onClick={() => setInspectorTab('security')}
                  className={`inline-flex items-center gap-1.5 px-3 py-2.5 text-xs font-medium border-b-2 transition-colors cursor-pointer ${
                    inspectorTab === 'security'
                      ? 'border-[#4f7cff] text-white'
                      : 'border-transparent text-[#8a8a9e] hover:text-[#d4d4e0]'
                  }`}
                >
                  <TierIcon tier={activeTier} />
                  安全与 Workers AI 审毒
                  {liveStaticReport.findings.length > 0 && (
                    <span
                      className={`px-1.5 py-0.2 rounded-full text-[10px] ${
                        activeTier === 'privileged'
                          ? 'bg-amber-500/20 text-amber-300'
                          : 'bg-rose-500/20 text-rose-300'
                      }`}
                    >
                      {liveStaticReport.findings.length}
                    </span>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => setInspectorTab('versions')}
                  className={`inline-flex items-center gap-1.5 px-3 py-2.5 text-xs font-medium border-b-2 transition-colors cursor-pointer ${
                    inspectorTab === 'versions'
                      ? 'border-[#4f7cff] text-white'
                      : 'border-transparent text-[#8a8a9e] hover:text-[#d4d4e0]'
                  }`}
                >
                  <History className="w-3.5 h-3.5" />
                  版本与 Diff
                </button>
                <button
                  type="button"
                  onClick={() => setInspectorTab('feedback')}
                  className={`inline-flex items-center gap-1.5 px-3 py-2.5 text-xs font-medium border-b-2 transition-colors cursor-pointer ${
                    inspectorTab === 'feedback'
                      ? 'border-[#4f7cff] text-white'
                      : 'border-transparent text-[#8a8a9e] hover:text-[#d4d4e0]'
                  }`}
                >
                  <MessageSquare className="w-3.5 h-3.5" />
                  实测反馈
                </button>
                <button
                  type="button"
                  onClick={() => setInspectorTab('console')}
                  className={`inline-flex items-center gap-1.5 px-3 py-2.5 text-xs font-medium border-b-2 transition-colors cursor-pointer ${
                    inspectorTab === 'console'
                      ? 'border-[#4f7cff] text-white'
                      : 'border-transparent text-[#8a8a9e] hover:text-[#d4d4e0]'
                  }`}
                >
                  <Terminal className="w-3.5 h-3.5" />
                  沙箱控制台 ({snapshot?.logs.length ?? 0})
                </button>
              </div>
              <span className="hidden sm:inline text-[10px] text-[#727285]">
                可直接修改主 .jsx 代码并点击「运行沙箱预览」实时测试
              </span>
            </div>

            <div className="p-4 space-y-3">
              {inspectorTab === 'code' && (
                <>
                  {isMultiFileBundle && (
                    <div className="flex items-center flex-wrap gap-1.5">
                      <button
                        type="button"
                        onClick={() => setActiveCodeFile(activeScript.filename)}
                        className={`px-2.5 py-1 rounded text-[11px] font-mono border cursor-pointer ${
                          isViewingEntryFile
                            ? 'bg-[#262d47] border-[#4f7cff] text-white'
                            : 'bg-[#121217] border-[#2c2c38] text-[#9898ac] hover:text-white'
                        }`}
                      >
                        {activeScript.filename} (主入口)
                      </button>
                      {companionCodeNames.map((name) => (
                        <button
                          key={name}
                          type="button"
                          onClick={() => setActiveCodeFile(name)}
                          className={`px-2.5 py-1 rounded text-[11px] font-mono border cursor-pointer ${
                            activeCodeFile === name
                              ? 'bg-amber-500/20 border-amber-400/70 text-amber-100'
                              : 'bg-[#121217] border-[#2c2c38] text-[#9898ac] hover:text-white'
                          }`}
                        >
                          {name} (配套 JS)
                        </button>
                      ))}
                      {bundleFiles
                        .filter((f) => f.role === 'asset')
                        .map((asset) => (
                          <span
                            key={asset.name}
                            className="px-2.5 py-1 rounded text-[11px] font-mono bg-[#121217] border border-[#252530] text-[#7a7a90]"
                          >
                            {asset.name} (附件 · {(asset.byteSize / 1024).toFixed(1)}KB)
                          </span>
                        ))}
                    </div>
                  )}

                  {isViewingEntryFile ? (
                    <CodeEditor
                      key={`${activeScript.id}:${activeCodeFile}`}
                      value={editorSource}
                      onChange={(next) => {
                        setEditorSource(next);
                        setIsDirty(next !== activeScript.source);
                      }}
                      highlightedLines={highlightedLinesForActiveFile}
                      jumpRequest={jumpRequest}
                    />
                  ) : (
                    <CodeEditor
                      key={`${activeScript.id}:${activeCodeFile}`}
                      value={activeScript.companionSources?.[activeCodeFile] ?? ''}
                      readOnly
                      highlightedLines={highlightedLinesForActiveFile}
                      jumpRequest={jumpRequest}
                    />
                  )}
                </>
              )}

              {inspectorTab === 'security' && (
                <div className="space-y-3">
                  {reauditError && (
                    <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                      {reauditError}
                    </div>
                  )}
                  <SecurityReportPanel
                    staticReport={liveStaticReport}
                    aiAudit={isDirty ? null : activeScript.aiAudit}
                    status={activeScript.status}
                    canReaudit={!activeScript.isSample && !isDirty}
                    reauditing={reauditing}
                    onReaudit={() => void handleReaudit()}
                    onJumpToLine={handleJumpToLine}
                  />
                </div>
              )}

              {inspectorTab === 'versions' && (
                <VersionsPanel
                  script={activeScript}
                  currentEditorSource={editorSource}
                  isDirty={isDirty}
                  onRolledBack={handleAuthorUpdated}
                />
              )}

              {inspectorTab === 'feedback' && (
                <FeedbackPanel
                  scriptId={activeScript.id}
                  isSample={activeScript.isSample}
                  turnstileSiteKey={turnstileSiteKey}
                />
              )}

              {inspectorTab === 'console' && (
                <div className="rounded-lg bg-[#0f0f13] border border-[#262632] p-3 font-mono text-[11px] space-y-1.5 max-h-64 overflow-y-auto">
                  {!snapshot || snapshot.logs.length === 0 ? (
                    <p className="text-[#6e6e80]">暂无沙箱日志输出。</p>
                  ) : (
                    snapshot.logs.map((entry, idx) => (
                      <div
                        key={idx}
                        className={`flex items-start gap-2 ${
                          entry.level === 'security'
                            ? 'text-amber-200 bg-amber-500/10 px-2 py-1 rounded'
                            : entry.level === 'error'
                              ? 'text-orange-300'
                              : entry.level === 'warn'
                                ? 'text-amber-300'
                                : 'text-[#b8c4e0]'
                        }`}
                      >
                        <span className="uppercase text-[10px] opacity-70 shrink-0">
                          [{entry.level}]
                        </span>
                        <span className="break-all">{entry.message}</span>
                      </div>
                    ))
                  )}
                </div>
              )}
            </div>
          </section>
        </main>
      </div>
      )}

      <UploadModal
        open={uploadOpen}
        turnstileSiteKey={turnstileSiteKey}
        onClose={() => setUploadOpen(false)}
        onUploaded={handleUploaded}
      />

      <InstallGuideModal
        open={installGuideOpen}
        script={activeScript}
        tier={activeTier}
        onClose={() => setInstallGuideOpen(false)}
      />

      <EmbedCodeModal
        open={embedModalOpen}
        script={activeScript}
        onClose={() => setEmbedModalOpen(false)}
      />

      {!activeScript.isSample && (
        <AuthorManageModal
          open={authorManageOpen}
          script={activeScript}
          currentEditorSource={editorSource}
          onClose={() => setAuthorManageOpen(false)}
          onUpdated={handleAuthorUpdated}
          onDeleted={handleAuthorDeleted}
        />
      )}
    </div>
  );
};
