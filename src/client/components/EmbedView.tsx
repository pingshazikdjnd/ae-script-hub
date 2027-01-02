import React, { useCallback, useEffect, useRef, useState } from 'react';
import { ExternalLink, Film, LayoutPanelLeft, RefreshCw } from 'lucide-react';
import { SAMPLE_SCRIPTS } from '../../shared/sample-scripts.ts';
import type { SandboxSnapshot, ScriptDetail, UIEventPayload } from '../../shared/types.ts';
import { AeSandboxClient } from '../sandbox/sandbox-client.ts';
import { loadBundledPreviewAssets } from '../utils/bundle-assets.ts';
import { CompViewport } from './CompViewport.tsx';
import { ScriptUIRenderer } from './ScriptUIRenderer.tsx';

type EmbedMode = 'both' | 'comp' | 'ui';

interface EmbedViewProps {
  scriptId: string;
}

function readInitialMode(): EmbedMode {
  if (typeof window === 'undefined') return 'both';
  const v = new URLSearchParams(window.location.search).get('view');
  if (v === 'comp' || v === 'ui' || v === 'both') return v;
  return 'both';
}

export const EmbedView: React.FC<EmbedViewProps> = ({ scriptId }) => {
  const [script, setScript] = useState<ScriptDetail | null>(null);
  const [snapshot, setSnapshot] = useState<SandboxSnapshot | null>(null);
  const [mode, setMode] = useState<EmbedMode>(readInitialMode);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const sandboxRef = useRef<AeSandboxClient | null>(null);
  const mountedRef = useRef(true);
  const sandboxRunEpochRef = useRef(0);
  const runSeqRef = useRef(0);
  const lastAppliedSeqRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    const client = new AeSandboxClient();
    sandboxRef.current = client;
    return () => {
      mountedRef.current = false;
      client.dispose();
      sandboxRef.current = null;
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();
    async function boot() {
      setLoading(true);
      setError(null);
      try {
        let detail = SAMPLE_SCRIPTS.find((s) => s.id === scriptId) ?? null;
        if (!detail) {
          const res = await fetch(`/api/scripts/${encodeURIComponent(scriptId)}`, {
            signal: controller.signal,
          });
          if (cancelled || !mountedRef.current) return;
          if (!res.ok) throw new Error('脚本不存在或已被下架');
          const data = (await res.json().catch(() => ({}))) as { script?: ScriptDetail };
          if (cancelled || !mountedRef.current) return;
          if (!data.script) throw new Error('脚本数据无效');
          detail = data.script;
        }
        if (cancelled || !mountedRef.current) return;
        setScript(detail);
        const assets = await loadBundledPreviewAssets(detail);
        if (cancelled || !mountedRef.current || !sandboxRef.current) return;
        const runEpoch = ++sandboxRunEpochRef.current;
        const seq = ++runSeqRef.current;
        const snap = await sandboxRef.current.run(detail.source, assets);
        if (cancelled || !mountedRef.current || snap.cancelled) return;
        const isTerminalSessionError =
          Boolean(snap.error) &&
          runEpoch === sandboxRunEpochRef.current &&
          seq > lastAppliedSeqRef.current;
        if (seq !== runSeqRef.current && !isTerminalSessionError) return;
        lastAppliedSeqRef.current = seq;
        setSnapshot(snap);
      } catch (err) {
        if (!cancelled && mountedRef.current && !controller.signal.aborted) {
          setError(err instanceof Error ? err.message : '加载嵌入预览失败');
        }
      } finally {
        if (!cancelled && mountedRef.current) setLoading(false);
      }
    }
    void boot();
    return () => {
      cancelled = true;
      sandboxRunEpochRef.current++;
      runSeqRef.current++;
      controller.abort();
    };
  }, [scriptId]);

  const handleUiEvent = useCallback(async (ev: UIEventPayload) => {
    if (!sandboxRef.current) return;
    const runEpoch = sandboxRunEpochRef.current;
    const seq = ++runSeqRef.current;
    const snap = await sandboxRef.current.sendUiEvent(ev);
    if (!mountedRef.current || snap.cancelled) return;
    const isTerminalSessionError =
      Boolean(snap.error) &&
      runEpoch === sandboxRunEpochRef.current &&
      seq > lastAppliedSeqRef.current;
    if (seq !== runSeqRef.current && !isTerminalSessionError) return;
    lastAppliedSeqRef.current = seq;
    setSnapshot(snap);
  }, []);

  const hasUi = Boolean(snapshot?.uiRoot);
  const hasComp = Boolean(snapshot && snapshot.comps.length > 0);
  const effectiveMode: EmbedMode =
    mode === 'both' ? (hasUi && hasComp ? 'both' : hasComp ? 'comp' : 'ui') : mode;

  return (
    <div className="min-h-screen flex flex-col bg-[#111116] text-[#e5e5ec] p-3 gap-2.5">
      {/* Slim Embed Top Bar */}
      <div className="flex items-center justify-between gap-2 px-3 py-1.5 rounded-lg border border-[#262632] bg-[#17171f] text-xs">
        <div className="flex items-center gap-2 min-w-0">
          <div className="w-5 h-5 rounded bg-gradient-to-br from-[#4f7cff] to-[#7b5cff] flex items-center justify-center font-bold text-[10px] text-white shrink-0">
            AE
          </div>
          <span className="font-semibold text-white truncate">
            {script?.title ?? 'AE Script Hub Embed'}
          </span>
          {script && (
            <span className="hidden sm:inline text-[10px] text-[#808096] truncate">
              by {script.author}
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          <div className="inline-flex rounded bg-[#101015] border border-[#282834] p-0.5 text-[10px]">
            {(
              [
                ['both', '双屏'],
                ['comp', '画布'],
                ['ui', '面板'],
              ] as const
            ).map(([k, label]) => (
              <button
                key={k}
                type="button"
                onClick={() => setMode(k)}
                className={`px-2 py-0.5 rounded transition-colors cursor-pointer ${
                  mode === k ? 'bg-[#2a3350] text-white' : 'text-[#84849a] hover:text-white'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
          <a
            href={`/s/${encodeURIComponent(scriptId)}`}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#22222c] hover:bg-[#2e2e3d] border border-[#323242] text-[11px] text-[#9ebaff]"
          >
            <span>打开完整工作台</span>
            <ExternalLink className="w-3 h-3" />
          </a>
        </div>
      </div>

      {/* Body */}
      {loading ? (
        <div className="flex-1 flex items-center justify-center gap-2 text-xs text-[#8a8aa0] rounded-lg border border-[#252530] bg-[#16161d]">
          <RefreshCw className="w-4 h-4 animate-spin text-[#6691ff]" />
          <span>正在空源沙箱中解析 AE 脚本...</span>
        </div>
      ) : error ? (
        <div className="flex-1 flex items-center justify-center text-xs text-rose-300 rounded-lg border border-rose-500/30 bg-rose-500/10 p-6">
          {error}
        </div>
      ) : (
        <div className="flex-1 flex flex-col gap-2.5 min-h-0">
          {snapshot?.error && (
            <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-300 font-mono">
              {snapshot.error}
            </div>
          )}
          <div
            className={`flex-1 grid gap-3 min-h-0 ${
              effectiveMode === 'both' ? 'grid-cols-1 md:grid-cols-12' : 'grid-cols-1'
            }`}
          >
            {(effectiveMode === 'both' || effectiveMode === 'ui') && (
              <div
                className={`${
                  effectiveMode === 'both' ? 'md:col-span-5' : ''
                } rounded-lg border border-[#262632] bg-[#17171e] p-3 flex flex-col gap-2 overflow-y-auto`}
              >
                <div className="flex items-center gap-1.5 text-[11px] font-medium text-[#c8c8da]">
                  <LayoutPanelLeft className="w-3.5 h-3.5 text-[#6691ff]" />
                  <span>ScriptUI 面板</span>
                </div>
                <ScriptUIRenderer root={snapshot?.uiRoot ?? null} onEvent={handleUiEvent} />
              </div>
            )}

            {(effectiveMode === 'both' || effectiveMode === 'comp') && (
              <div
                className={`${
                  effectiveMode === 'both' ? 'md:col-span-7' : ''
                } rounded-lg border border-[#262632] bg-[#17171e] p-3 flex flex-col gap-2`}
              >
                <div className="flex items-center justify-between text-[11px] font-medium text-[#c8c8da]">
                  <span className="inline-flex items-center gap-1.5">
                    <Film className="w-3.5 h-3.5 text-emerald-400" />
                    <span>合成画布预览</span>
                  </span>
                  {snapshot && (
                    <span className="font-mono text-[10px] text-[#7a7a90]">
                      {snapshot.executionMs}ms · Null-Origin CSP
                    </span>
                  )}
                </div>
                <CompViewport
                  comps={snapshot?.comps ?? []}
                  activeCompId={snapshot?.activeCompId ?? null}
                  compact
                />
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
