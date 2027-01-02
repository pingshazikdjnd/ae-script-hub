import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Download,
  GitCompare,
  History,
  RefreshCw,
  RotateCcw,
} from 'lucide-react';
import { computeLineDiff } from '../../shared/diff.ts';
import type { ScriptDetail, ScriptVersionRecord } from '../../shared/types.ts';
import { getLocalManageToken } from './AuthorManageModal.tsx';

interface VersionsPanelProps {
  script: ScriptDetail;
  currentEditorSource: string;
  isDirty: boolean;
  onRolledBack: (updated: ScriptDetail) => void;
}

const EDITOR_VIRTUAL_ID = '__editor__';

export const VersionsPanel: React.FC<VersionsPanelProps> = ({
  script,
  currentEditorSource,
  isDirty,
  onRolledBack,
}) => {
  const [versions, setVersions] = useState<ScriptVersionRecord[]>([]);
  const [loadedScriptId, setLoadedScriptId] = useState<string>('');
  const [loading, setLoading] = useState(true);
  const [baseId, setBaseId] = useState<string>('');
  const [targetId, setTargetId] = useState<string>('');
  const [sourceCache, setSourceCache] = useState<Record<string, string>>({});
  const [diffLoading, setDiffLoading] = useState(false);
  const [onlyChanges, setOnlyChanges] = useState(true);
  const [rollingBackId, setRollingBackId] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const activeScriptIdRef = useRef(script.id);
  activeScriptIdRef.current = script.id;
  const isDirtyRef = useRef(isDirty);
  isDirtyRef.current = isDirty;
  const sourceCacheRef = useRef<Record<string, string>>({});
  const versionsAbortRef = useRef<AbortController | null>(null);
  const versionsSeqRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      versionsAbortRef.current?.abort();
      versionsAbortRef.current = null;
    };
  }, []);

  const loadVersions = useCallback(async () => {
    const targetScriptId = script.id;
    if (!mountedRef.current || activeScriptIdRef.current !== targetScriptId) {
      return;
    }
    const seq = ++versionsSeqRef.current;
    versionsAbortRef.current?.abort();
    const controller = new AbortController();
    versionsAbortRef.current = controller;

    setLoading(true);
    setNotice(null);
    try {
      const res = await fetch(`/api/scripts/${encodeURIComponent(targetScriptId)}/versions`, {
        signal: controller.signal,
      });
      if (!mountedRef.current || seq !== versionsSeqRef.current || activeScriptIdRef.current !== targetScriptId) {
        return;
      }
      const data = (await res.json().catch(() => ({}))) as {
        versions?: ScriptVersionRecord[];
        error?: string;
      };
      if (!mountedRef.current || seq !== versionsSeqRef.current || activeScriptIdRef.current !== targetScriptId) {
        return;
      }
      if (!res.ok) {
        setVersions([]);
        setLoadedScriptId('');
        setBaseId('');
        setTargetId('');
        setNotice(data.error || `加载版本历史失败 (${res.status})`);
        return;
      }
      const list = data.versions ?? [];
      setVersions(list);
      setLoadedScriptId(targetScriptId);
      if (list.length >= 2) {
        setBaseId(list[1].id);
        setTargetId(isDirtyRef.current ? EDITOR_VIRTUAL_ID : list[0].id);
      } else if (list.length === 1) {
        setBaseId(list[0].id);
        setTargetId(EDITOR_VIRTUAL_ID);
      } else {
        setBaseId('');
        setTargetId('');
      }
    } catch (err) {
      if (
        controller.signal.aborted ||
        (err instanceof Error && err.name === 'AbortError') ||
        !mountedRef.current ||
        seq !== versionsSeqRef.current ||
        activeScriptIdRef.current !== targetScriptId
      ) {
        return;
      }
      setNotice('加载版本历史时发生网络异常，请稍后重试。');
    } finally {
      if (versionsAbortRef.current === controller) {
        versionsAbortRef.current = null;
      }
      if (mountedRef.current && seq === versionsSeqRef.current) {
        setLoading(false);
      }
    }
  }, [script.id]);

  useEffect(() => {
    sourceCacheRef.current = {};
    setSourceCache({});
    setLoadedScriptId('');
    setBaseId('');
    setTargetId('');
    void loadVersions();
  }, [script.id, script.updatedAt, loadVersions]);

  const fetchVersionSource = useCallback(
    async (targetScriptId: string, vid: string, signal: AbortSignal): Promise<string> => {
      if (vid === EDITOR_VIRTUAL_ID) return '';
      if (sourceCacheRef.current[vid] !== undefined) return sourceCacheRef.current[vid];
      const res = await fetch(
        `/api/scripts/${encodeURIComponent(targetScriptId)}/versions/${encodeURIComponent(vid)}/source`,
        { signal },
      );
      if (!res.ok) {
        const errData = (await res.json().catch(() => ({}))) as { error?: string };
        throw new Error(errData.error || `加载版本源码失败 (${res.status})`);
      }
      const data = (await res.json().catch(() => ({}))) as { source?: string };
      const src = data.source ?? '';
      if (!signal.aborted && mountedRef.current && activeScriptIdRef.current === targetScriptId) {
        sourceCacheRef.current = { ...sourceCacheRef.current, [vid]: src };
        setSourceCache((prev) => ({ ...prev, [vid]: src }));
      }
      return src;
    },
    [],
  );

  useEffect(() => {
    if (!baseId || !targetId || loadedScriptId !== script.id) return;
    const needBase = baseId !== EDITOR_VIRTUAL_ID && sourceCacheRef.current[baseId] === undefined;
    const needTarget = targetId !== EDITOR_VIRTUAL_ID && sourceCacheRef.current[targetId] === undefined;
    if (!needBase && !needTarget) {
      setDiffLoading(false);
      return;
    }
    const targetScriptId = script.id;
    const controller = new AbortController();
    setDiffLoading(true);
    Promise.all([
      needBase ? fetchVersionSource(targetScriptId, baseId, controller.signal) : Promise.resolve(''),
      needTarget ? fetchVersionSource(targetScriptId, targetId, controller.signal) : Promise.resolve(''),
    ])
      .catch((err) => {
        if (
          controller.signal.aborted ||
          (err instanceof Error && err.name === 'AbortError') ||
          !mountedRef.current ||
          activeScriptIdRef.current !== targetScriptId
        ) {
          return;
        }
        setNotice(err instanceof Error ? err.message : '加载版本源码失败');
      })
      .finally(() => {
        if (!controller.signal.aborted && mountedRef.current && activeScriptIdRef.current === targetScriptId) {
          setDiffLoading(false);
        }
      });
    return () => {
      controller.abort();
    };
  }, [script.id, loadedScriptId, baseId, targetId, fetchVersionSource]);

  const baseSource = baseId === EDITOR_VIRTUAL_ID ? currentEditorSource : sourceCache[baseId];
  const targetSource = targetId === EDITOR_VIRTUAL_ID ? currentEditorSource : sourceCache[targetId];

  const diffResult = useMemo(() => {
    if (baseSource === undefined || targetSource === undefined) return null;
    return computeLineDiff(baseSource, targetSource);
  }, [baseSource, targetSource]);

  const visibleDiffLines = useMemo(() => {
    if (!diffResult) return [];
    if (!onlyChanges) return diffResult.lines.slice(0, 600);
    const keep = new Set<number>();
    diffResult.lines.forEach((line, idx) => {
      if (line.type !== 'equal') {
        for (let k = Math.max(0, idx - 3); k <= Math.min(diffResult.lines.length - 1, idx + 3); k++) {
          keep.add(k);
        }
      }
    });
    return diffResult.lines
      .map((line, idx) => ({ line, idx }))
      .filter(({ idx }) => keep.has(idx))
      .slice(0, 500);
  }, [diffResult, onlyChanges]);

  const handleRollback = async (ver: ScriptVersionRecord) => {
    let token = getLocalManageToken(script.id);
    if (!token) {
      token = window.prompt('请输入作者管理口令（aesh_...）以确认回滚：') || '';
    }
    if (!token.trim()) return;
    setRollingBackId(ver.id);
    setNotice(null);
    try {
      const res = await fetch(
        `/api/scripts/${encodeURIComponent(script.id)}/versions/${encodeURIComponent(ver.id)}/rollback`,
        {
          method: 'POST',
          headers: { 'X-Manage-Token': token.trim() },
        },
      );
      const data = (await res.json().catch(() => ({}))) as { script?: ScriptDetail; error?: string };
      if (!res.ok || !data.script) {
        setNotice(data.error || `回滚失败 (${res.status})`);
        return;
      }
      setNotice(`已成功回滚至 ${ver.versionLabel} 并生成新版本快照`);
      onRolledBack(data.script);
      void loadVersions();
    } catch (err) {
      if (mountedRef.current) {
        setNotice(err instanceof Error ? err.message : '回滚请求网络异常，请稍后重试');
      }
    } finally {
      if (mountedRef.current) {
        setRollingBackId(null);
      }
    }
  };

  if (loading) {
    return (
      <div className="flex items-center gap-2 text-xs text-[#88889e] py-4">
        <RefreshCw className="w-3.5 h-3.5 animate-spin" />
        <span>正在加载版本历史...</span>
      </div>
    );
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 text-xs">
      {/* Left: Version List */}
      <div className="lg:col-span-5 space-y-2">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-1.5 font-medium text-[#e0e0ec]">
            <History className="w-3.5 h-3.5 text-[#6691ff]" />
            <span>版本快照列表 ({versions.length})</span>
          </div>
          {!script.isSample && (
            <span className="text-[10px] text-[#7a7a90]">通过「作者管理」更新代码时自动记录快照</span>
          )}
        </div>

        {notice && (
          <div className="rounded border border-sky-500/35 bg-sky-500/10 px-2.5 py-1.5 text-[11px] text-sky-200">
            {notice}
          </div>
        )}

        <div className="space-y-1.5 max-h-72 overflow-y-auto pr-1">
          {versions.map((ver) => (
            <div
              key={ver.id}
              className={`rounded-lg border p-2.5 space-y-1.5 ${
                ver.isCurrent
                  ? 'border-[#4f7cff]/45 bg-[#1b2136]/60'
                  : 'border-[#292935] bg-[#131319]'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  <span className="px-1.5 py-0.5 rounded bg-[#272f4a] text-[#9ebdff] font-mono text-[10px] font-semibold">
                    {ver.versionLabel}
                  </span>
                  {ver.isCurrent && (
                    <span className="px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 text-[10px]">
                      当前版本
                    </span>
                  )}
                  <span className="text-[10px] text-[#7e7e94] font-mono">
                    {(ver.byteSize / 1024).toFixed(1)} KB
                  </span>
                </div>
                <span className="text-[10px] text-[#75758a] font-mono">
                  {new Date(ver.createdAt).toLocaleString()}
                </span>
              </div>

              <p className="text-[11px] text-[#c8c8d8]">{ver.changelog || '无更新说明'}</p>

              <div className="flex items-center gap-2 pt-0.5">
                <a
                  href={`/api/scripts/${encodeURIComponent(script.id)}/versions/${encodeURIComponent(ver.id)}/download`}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#20202b] hover:bg-[#2c2c3c] text-[10px] text-[#c2c2d4]"
                >
                  <Download className="w-3 h-3" />
                  下载
                </a>
                <button
                  type="button"
                  onClick={() => {
                    setBaseId(ver.id);
                    setTargetId(isDirty ? EDITOR_VIRTUAL_ID : versions[0]?.id || EDITOR_VIRTUAL_ID);
                  }}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#20202b] hover:bg-[#2c2c3c] text-[10px] text-[#9ebaff] cursor-pointer"
                >
                  <GitCompare className="w-3 h-3" />
                  设为对比基准
                </button>
                {!script.isSample && !ver.isCurrent && ver.id !== 'current' && (
                  <button
                    type="button"
                    disabled={rollingBackId === ver.id}
                    onClick={() => void handleRollback(ver)}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-[10px] text-amber-200 cursor-pointer disabled:opacity-50"
                  >
                    <RotateCcw className="w-3 h-3" />
                    {rollingBackId === ver.id ? '回滚中...' : '回滚到此版'}
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Right: Line Diff Viewer */}
      <div className="lg:col-span-7 flex flex-col gap-2 min-w-0">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 flex-wrap">
            <GitCompare className="w-3.5 h-3.5 text-emerald-400" />
            <span className="font-medium text-[#e0e0ec]">代码 Diff 对比</span>
            <select
              value={baseId}
              onChange={(e) => setBaseId(e.target.value)}
              className="rounded bg-[#111116] border border-[#2d2d3b] px-2 py-0.5 text-[11px] text-[#d6d6e2]"
            >
              {versions.map((v) => (
                <option key={v.id} value={v.id}>
                  基准: {v.versionLabel}
                </option>
              ))}
            </select>
            <span className="text-[#727286]">→</span>
            <select
              value={targetId}
              onChange={(e) => setTargetId(e.target.value)}
              className="rounded bg-[#111116] border border-[#2d2d3b] px-2 py-0.5 text-[11px] text-[#d6d6e2]"
            >
              <option value={EDITOR_VIRTUAL_ID}>
                目标: 当前编辑器{isDirty ? ' (未保存改动)' : ''}
              </option>
              {versions.map((v) => (
                <option key={v.id} value={v.id}>
                  目标: {v.versionLabel}
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-center gap-2">
            {diffResult && (
              <span className="font-mono text-[10px]">
                <span className="text-emerald-400">+{diffResult.added}</span>
                <span className="text-[#666678] mx-1">/</span>
                <span className="text-rose-400">-{diffResult.removed}</span>
              </span>
            )}
            <label className="inline-flex items-center gap-1 text-[10px] text-[#9a9ab0] cursor-pointer">
              <input
                type="checkbox"
                checked={onlyChanges}
                onChange={(e) => setOnlyChanges(e.target.checked)}
                className="accent-[#4f7cff]"
              />
              仅看改动
            </label>
          </div>
        </div>

        <div className="rounded-lg border border-[#262632] bg-[#0e0e13] font-mono text-[11px] max-h-72 overflow-auto">
          {diffLoading ? (
            <div className="p-4 text-[#78788e]">正在计算差异...</div>
          ) : !diffResult ? (
            <div className="p-4 text-[#78788e]">请选择要对比的两个版本。</div>
          ) : diffResult.added === 0 && diffResult.removed === 0 ? (
            <div className="p-4 text-emerald-300/80">
              两个版本代码完全一致（共 {diffResult.unchanged} 行）。在「脚本源码」中编辑任意行后可立即在此查看实时 Diff。
            </div>
          ) : (
            <div className="divide-y divide-[#171720]">
              {(onlyChanges
                ? (visibleDiffLines as { line: (typeof diffResult.lines)[number]; idx: number }[])
                : (visibleDiffLines as (typeof diffResult.lines)[number][]).map((line, idx) => ({
                    line,
                    idx,
                  }))
              ).map(({ line, idx }) => (
                <div
                  key={idx}
                  className={`flex items-start px-2 py-0.5 whitespace-pre ${
                    line.type === 'add'
                      ? 'bg-emerald-500/12 text-emerald-200'
                      : line.type === 'remove'
                        ? 'bg-rose-500/12 text-rose-200'
                        : 'text-[#8e8ea4]'
                  }`}
                >
                  <span className="w-8 shrink-0 text-right pr-2 text-[10px] text-[#5c5c70] select-none">
                    {line.oldLine ?? ''}
                  </span>
                  <span className="w-8 shrink-0 text-right pr-2 text-[10px] text-[#5c5c70] select-none">
                    {line.newLine ?? ''}
                  </span>
                  <span className="w-4 shrink-0 select-none">
                    {line.type === 'add' ? '+' : line.type === 'remove' ? '-' : ' '}
                  </span>
                  <span className="flex-1 overflow-x-visible">{line.text}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
