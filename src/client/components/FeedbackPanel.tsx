import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  MessageSquare,
  Pin,
  RefreshCw,
  Reply,
  Send,
  Trash2,
} from 'lucide-react';
import type { FeedbackVerdict, ScriptFeedbackRecord } from '../../shared/types.ts';
import { getLocalManageToken } from './AuthorManageModal.tsx';
import { TurnstileWidget } from './TurnstileWidget.tsx';

interface FeedbackPanelProps {
  scriptId: string;
  isSample?: boolean;
  turnstileSiteKey?: string;
}

const AE_VERSIONS = ['AE 2025', 'AE 2024', 'AE 2023', 'AE 2022', 'CC 2021 及更早'];
const OS_LIST = ['Windows 11/10', 'macOS Apple Silicon', 'macOS Intel'];

export const FeedbackPanel: React.FC<FeedbackPanelProps> = ({
  scriptId,
  isSample = false,
  turnstileSiteKey = '',
}) => {
  const [items, setItems] = useState<ScriptFeedbackRecord[]>([]);
  const [summary, setSummary] = useState({ total: 0, worksCount: 0, issueCount: 0 });
  const [loading, setLoading] = useState(true);

  const [authorName, setAuthorName] = useState('');
  const [aeVersion, setAeVersion] = useState('AE 2024');
  const [osPlatform, setOsPlatform] = useState('Windows 11/10');
  const [verdict, setVerdict] = useState<FeedbackVerdict>('works');
  const [content, setContent] = useState('');
  const [turnstileToken, setTurnstileToken] = useState('');
  const [turnstileResetNonce, setTurnstileResetNonce] = useState(0);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [replyingId, setReplyingId] = useState<string | null>(null);
  const [replyDraft, setReplyDraft] = useState('');
  const [hasManageToken, setHasManageToken] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const activeScriptIdRef = useRef(scriptId);
  activeScriptIdRef.current = scriptId;
  const loadAbortRef = useRef<AbortController | null>(null);
  const loadSeqRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      loadAbortRef.current?.abort();
      loadAbortRef.current = null;
    };
  }, []);

  const loadFeedback = useCallback(async () => {
    const targetScriptId = scriptId;
    if (!mountedRef.current || activeScriptIdRef.current !== targetScriptId) {
      return;
    }
    const seq = ++loadSeqRef.current;
    loadAbortRef.current?.abort();
    const controller = new AbortController();
    loadAbortRef.current = controller;

    setLoading(true);
    setLoadError(null);
    try {
      const res = await fetch(`/api/scripts/${encodeURIComponent(targetScriptId)}/feedback`, {
        signal: controller.signal,
      });
      if (!mountedRef.current || seq !== loadSeqRef.current || activeScriptIdRef.current !== targetScriptId) {
        return;
      }
      const data = (await res.json().catch(() => ({}))) as {
        feedback?: ScriptFeedbackRecord[];
        summary?: { total: number; worksCount: number; issueCount: number };
        error?: string;
      };
      if (!mountedRef.current || seq !== loadSeqRef.current || activeScriptIdRef.current !== targetScriptId) {
        return;
      }
      if (!res.ok) {
        setLoadError(data.error || `加载社区反馈失败 (${res.status})`);
        return;
      }
      setItems(data.feedback ?? []);
      setSummary(data.summary ?? { total: 0, worksCount: 0, issueCount: 0 });
    } catch (err) {
      if (
        controller.signal.aborted ||
        (err instanceof Error && err.name === 'AbortError') ||
        !mountedRef.current ||
        seq !== loadSeqRef.current ||
        activeScriptIdRef.current !== targetScriptId
      ) {
        return;
      }
      setLoadError('加载社区反馈失败，请检查网络连接后重试。');
    } finally {
      if (loadAbortRef.current === controller) {
        loadAbortRef.current = null;
      }
      if (mountedRef.current && seq === loadSeqRef.current) {
        setLoading(false);
      }
    }
  }, [scriptId]);

  useEffect(() => {
    setHasManageToken(!isSample && Boolean(getLocalManageToken(scriptId)));
    setError(null);
    setLoadError(null);
    setActionError(null);
    setReplyingId(null);
    setReplyDraft('');
    void loadFeedback();
  }, [scriptId, isSample, loadFeedback]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = content.trim();
    if (trimmed.length < 2) {
      setError('反馈内容至少需要 2 个字符。');
      return;
    }
    if (turnstileSiteKey && !turnstileToken) {
      setError('请先完成人机验证再提交反馈。');
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const res = await fetch(`/api/scripts/${encodeURIComponent(scriptId)}/feedback`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          authorName: authorName.trim() || '匿名用户',
          aeVersion,
          osPlatform,
          verdict,
          content: trimmed,
          turnstileToken: turnstileToken || undefined,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        item?: ScriptFeedbackRecord;
        error?: string;
      };
      if (!res.ok || !data.item) {
        setError(data.error || `提交反馈失败 (${res.status})`);
        return;
      }
      setContent('');
      void loadFeedback();
    } catch {
      setError('网络请求失败，请稍后重试');
    } finally {
      setSubmitting(false);
      setTurnstileToken('');
      setTurnstileResetNonce((n) => n + 1);
    }
  };

  const getTokenOrPrompt = (): string => {
    const local = getLocalManageToken(scriptId);
    if (local) return local;
    return window.prompt('请输入作者管理口令（aesh_...）以执行此操作：') || '';
  };

  const handleTogglePin = async (item: ScriptFeedbackRecord) => {
    if (busyId) return;
    const token = getTokenOrPrompt();
    if (!token.trim()) return;
    setBusyId(item.id);
    setActionError(null);
    try {
      const res = await fetch(
        `/api/scripts/${encodeURIComponent(scriptId)}/feedback/${encodeURIComponent(item.id)}`,
        {
          method: 'PATCH',
          headers: {
            'Content-Type': 'application/json',
            'X-Manage-Token': token.trim(),
          },
          body: JSON.stringify({ isPinned: !item.isPinned }),
        },
      );
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setActionError(data.error || `更新置顶状态失败 (${res.status})`);
        return;
      }
      void loadFeedback();
    } catch {
      setActionError('更新置顶状态时发生网络异常，请稍后重试');
    } finally {
      if (mountedRef.current) setBusyId(null);
    }
  };

  const handleSaveReply = async (feedbackId: string) => {
    if (busyId) return;
    const token = getTokenOrPrompt();
    if (!token.trim()) return;
    setBusyId(feedbackId);
    setActionError(null);
    try {
      const res = await fetch(
        `/api/scripts/${encodeURIComponent(scriptId)}/feedback/${encodeURIComponent(feedbackId)}`,
        {
          method: 'PATCH',
          headers: {
            'Content-Type': 'application/json',
            'X-Manage-Token': token.trim(),
          },
          body: JSON.stringify({ authorReply: replyDraft.trim().slice(0, 500) }),
        },
      );
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setActionError(data.error || `保存作者回复失败 (${res.status})`);
        return;
      }
      setReplyingId(null);
      setReplyDraft('');
      void loadFeedback();
    } catch {
      setActionError('保存作者回复时发生网络异常，请稍后重试');
    } finally {
      if (mountedRef.current) setBusyId(null);
    }
  };

  const handleDelete = async (feedbackId: string) => {
    if (busyId) return;
    const token = getTokenOrPrompt();
    if (!token.trim()) return;
    setBusyId(feedbackId);
    setActionError(null);
    try {
      const res = await fetch(
        `/api/scripts/${encodeURIComponent(scriptId)}/feedback/${encodeURIComponent(feedbackId)}`,
        {
          method: 'DELETE',
          headers: { 'X-Manage-Token': token.trim() },
        },
      );
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) {
        setActionError(data.error || `删除反馈失败 (${res.status})`);
        return;
      }
      void loadFeedback();
    } catch {
      setActionError('删除反馈时发生网络异常，请稍后重试');
    } finally {
      if (mountedRef.current) setBusyId(null);
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 text-xs">
      {/* Left: Submit Form */}
      <form
        onSubmit={handleSubmit}
        className="lg:col-span-5 rounded-lg border border-[#282834] bg-[#131319] p-3.5 space-y-3 self-start"
      >
        <div className="flex items-center justify-between">
          <span className="font-medium text-white">提交 AE 实测兼容性反馈</span>
          <span className="text-[10px] text-[#7a7a90]">免注册 · 限流防刷</span>
        </div>

        <div className="grid grid-cols-3 gap-1.5">
          {(
            [
              ['works', '实测可用', 'border-emerald-500/50 bg-emerald-500/15 text-emerald-200'],
              ['issue', '遇到报错', 'border-amber-500/50 bg-amber-500/15 text-amber-200'],
              ['comment', '普通留言', 'border-[#4f7cff]/60 bg-[#252e4a] text-[#b4ccff]'],
            ] as const
          ).map(([k, label, activeCls]) => (
            <button
              key={k}
              type="button"
              onClick={() => setVerdict(k)}
              className={`py-1.5 rounded border text-[11px] font-medium cursor-pointer transition-colors ${
                verdict === k
                  ? activeCls
                  : 'border-[#2b2b38] bg-[#181820] text-[#8d8da2] hover:text-white'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="grid grid-cols-2 gap-2">
          <div>
            <label className="block text-[10px] text-[#8f8fa6] mb-1">AE 版本</label>
            <select
              value={aeVersion}
              onChange={(e) => setAeVersion(e.target.value)}
              className="w-full rounded bg-[#0e0e13] border border-[#2d2d3b] px-2 py-1.5 text-[11px] text-[#e0e0ec]"
            >
              {AE_VERSIONS.map((v) => (
                <option key={v} value={v}>
                  {v}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-[10px] text-[#8f8fa6] mb-1">操作系统</label>
            <select
              value={osPlatform}
              onChange={(e) => setOsPlatform(e.target.value)}
              className="w-full rounded bg-[#0e0e13] border border-[#2d2d3b] px-2 py-1.5 text-[11px] text-[#e0e0ec]"
            >
              {OS_LIST.map((os) => (
                <option key={os} value={os}>
                  {os}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div>
          <label className="block text-[10px] text-[#8f8fa6] mb-1">昵称（可选）</label>
          <input
            type="text"
            maxLength={40}
            value={authorName}
            onChange={(e) => setAuthorName(e.target.value)}
            placeholder="例如：剪辑师阿杰 / 匿名用户"
            className="w-full rounded bg-[#0e0e13] border border-[#2d2d3b] px-2.5 py-1.5 text-[11px] text-white placeholder:text-[#5c5c70] focus:outline-none focus:border-[#4f7cff]"
          />
        </div>

        <div>
          <label className="block text-[10px] text-[#8f8fa6] mb-1">实测详情 / 建议 *</label>
          <textarea
            rows={3}
            required
            minLength={2}
            maxLength={600}
            value={content}
            onChange={(e) => setContent(e.target.value)}
            placeholder="例如：AE 2024 Win11 实测丝滑运行；或描述报错行号与环境..."
            className="w-full rounded bg-[#0e0e13] border border-[#2d2d3b] px-2.5 py-1.5 text-[11px] text-white placeholder:text-[#5c5c70] focus:outline-none focus:border-[#4f7cff]"
          />
        </div>

        {turnstileSiteKey && (
          <TurnstileWidget
            siteKey={turnstileSiteKey}
            onToken={setTurnstileToken}
            resetNonce={turnstileResetNonce}
          />
        )}

        {error && (
          <div className="rounded border border-rose-500/40 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-300">
            {error}
          </div>
        )}

        <button
          type="submit"
          disabled={submitting || !content.trim()}
          className="w-full inline-flex items-center justify-center gap-1.5 py-1.5 rounded-md bg-[#4f7cff] hover:bg-[#3f6ef7] text-white font-medium disabled:opacity-50 cursor-pointer"
        >
          <Send className="w-3.5 h-3.5" />
          {submitting ? '提交中...' : '发布反馈'}
        </button>
      </form>

      {/* Right: Compatibility Summary & Feed */}
      <div className="lg:col-span-7 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/35 text-emerald-300 text-[11px]">
              <CheckCircle2 className="w-3 h-3" />
              {summary.worksCount} 条实测可用
            </span>
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/35 text-amber-200 text-[11px]">
              <AlertTriangle className="w-3 h-3" />
              {summary.issueCount} 条问题反馈
            </span>
            <span className="text-[11px] text-[#7e7e94]">共 {summary.total} 条记录</span>
          </div>
          {hasManageToken && (
            <span className="text-[10px] text-amber-300">已识别作者口令（可置顶 / 回复 / 删除）</span>
          )}
        </div>

        {(loadError || actionError) && (
          <div className="rounded border border-rose-500/40 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-300">
            {actionError || loadError}
          </div>
        )}

        {loading ? (
          <div className="flex items-center gap-2 text-[#828298] py-4">
            <RefreshCw className="w-3.5 h-3.5 animate-spin" />
            <span>正在加载社区反馈...</span>
          </div>
        ) : items.length === 0 ? (
          <div className="rounded-lg border border-dashed border-[#2c2c38] bg-[#131319] p-6 text-center text-[#78788e]">
            <MessageSquare className="w-5 h-5 mx-auto mb-1.5 opacity-60" />
            还没有人提交实测反馈，欢迎在左侧打卡你的 AE 版本兼容性！
          </div>
        ) : (
          <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
            {items.map((item) => (
              <div
                key={item.id}
                className={`rounded-lg border p-3 space-y-2 ${
                  item.isPinned
                    ? 'border-amber-500/40 bg-amber-500/6'
                    : 'border-[#272733] bg-[#131319]'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 flex-wrap">
                    {item.isPinned && (
                      <span className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-200 text-[10px]">
                        <Pin className="w-2.5 h-2.5" />
                        置顶
                      </span>
                    )}
                    <span className="font-medium text-white">{item.authorName}</span>
                    {item.verdict === 'works' && (
                      <span className="px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 text-[10px]">
                        实测可用
                      </span>
                    )}
                    {item.verdict === 'issue' && (
                      <span className="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-200 text-[10px]">
                        遇到问题
                      </span>
                    )}
                    {item.aeVersion && (
                      <span className="px-1.5 py-0.5 rounded bg-[#202332] text-[#9ebaff] font-mono text-[10px]">
                        {item.aeVersion}
                      </span>
                    )}
                    {item.osPlatform && (
                      <span className="px-1.5 py-0.5 rounded bg-[#1d1d26] text-[#9c9cb0] text-[10px]">
                        {item.osPlatform}
                      </span>
                    )}
                  </div>
                  <span className="text-[10px] text-[#707084] font-mono">
                    {new Date(item.createdAt).toLocaleString()}
                  </span>
                </div>

                <p className="text-[#d6d6e2] whitespace-pre-wrap break-words leading-relaxed">
                  {item.content}
                </p>

                {item.authorReply && (
                  <div className="rounded bg-[#1a2033] border border-[#324066] px-2.5 py-2 text-[11px] text-[#cfe0ff]">
                    <span className="font-semibold text-[#8fb4ff] mr-1.5">作者回复:</span>
                    {item.authorReply}
                  </div>
                )}

                {!isSample && hasManageToken && (
                  <div className="flex items-center gap-2 pt-1 border-t border-[#22222c]">
                    <button
                      type="button"
                      disabled={busyId === item.id}
                      onClick={() => void handleTogglePin(item)}
                      className="inline-flex items-center gap-1 text-[10px] text-[#9898ae] hover:text-amber-200 cursor-pointer disabled:opacity-50"
                    >
                      <Pin className="w-3 h-3" />
                      {item.isPinned ? '取消置顶' : '置顶'}
                    </button>
                    <button
                      type="button"
                      disabled={busyId === item.id}
                      onClick={() => {
                        setReplyingId(replyingId === item.id ? null : item.id);
                        setReplyDraft(item.authorReply || '');
                      }}
                      className="inline-flex items-center gap-1 text-[10px] text-[#9898ae] hover:text-[#8fb4ff] cursor-pointer disabled:opacity-50"
                    >
                      <Reply className="w-3 h-3" />
                      回复
                    </button>
                    <button
                      type="button"
                      disabled={busyId === item.id}
                      onClick={() => void handleDelete(item.id)}
                      className="inline-flex items-center gap-1 text-[10px] text-[#9898ae] hover:text-rose-300 cursor-pointer disabled:opacity-50"
                    >
                      <Trash2 className="w-3 h-3" />
                      删除
                    </button>
                  </div>
                )}

                {replyingId === item.id && (
                  <div className="flex items-center gap-1.5 pt-1">
                    <input
                      type="text"
                      maxLength={500}
                      value={replyDraft}
                      onChange={(e) => setReplyDraft(e.target.value)}
                      placeholder="输入作者回复..."
                      className="flex-1 rounded bg-[#0e0e13] border border-[#343444] px-2 py-1 text-[11px] text-white"
                    />
                    <button
                      type="button"
                      disabled={busyId === item.id}
                      onClick={() => void handleSaveReply(item.id)}
                      className="px-2.5 py-1 rounded bg-[#4f7cff] hover:bg-[#3f6ef7] text-white text-[11px] cursor-pointer disabled:opacity-50"
                    >
                      {busyId === item.id ? '保存中...' : '保存'}
                    </button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
