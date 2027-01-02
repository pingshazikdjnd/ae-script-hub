import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowLeft,
  CheckCircle2,
  ExternalLink,
  EyeOff,
  Film,
  Flag,
  KeyRound,
  Layers,
  LogOut,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Wrench,
} from 'lucide-react';
import type { ScriptRecord, ScriptStatus, VfxClipRecord } from '../../shared/types.ts';

interface AdminDashboardProps {
  onBackToStudio: (openScriptId?: string) => void;
}

interface AdminStats {
  total: number;
  published: number;
  flagged: number;
  auditing: number;
  rejected: number;
  totalBytes: number;
}

interface AdminVfxStats {
  total: number;
  published: number;
  hidden: number;
  totalBytes: number;
}

interface AdminAuthInfo {
  ok: boolean;
  actor?: string;
  method?: 'cloudflare-access' | 'admin-secret' | 'local-dev';
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function readStoredAdminKey(): string {
  try {
    return sessionStorage.getItem('aesh_admin_key') || '';
  } catch {
    return '';
  }
}

export const AdminDashboard: React.FC<AdminDashboardProps> = ({ onBackToStudio }) => {
  const [adminKey, setAdminKey] = useState<string>(() => readStoredAdminKey());
  const adminKeyRef = useRef<string>(adminKey);
  adminKeyRef.current = adminKey;
  const [keyInput, setKeyInput] = useState('');
  const [unauthorized, setUnauthorized] = useState(false);
  const unauthorizedRef = useRef(unauthorized);
  unauthorizedRef.current = unauthorized;
  const [unlockError, setUnlockError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const mountedRef = useRef(true);
  const requestGenRef = useRef(0);
  const authGenRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      requestGenRef.current += 1;
      authGenRef.current += 1;
    };
  }, []);

  const [auth, setAuth] = useState<AdminAuthInfo | null>(null);
  const [stats, setStats] = useState<AdminStats | null>(null);
  const [vfxStats, setVfxStats] = useState<AdminVfxStats | null>(null);
  const [scripts, setScripts] = useState<ScriptRecord[]>([]);
  const [vfxClips, setVfxClips] = useState<VfxClipRecord[]>([]);
  const [section, setSection] = useState<'scripts' | 'vfx'>('scripts');
  const [filter, setFilter] = useState<'all' | ScriptStatus>('all');

  const buildHeaders = useCallback(
    (extra?: Record<string, string>, keyOverride?: string) => {
      const h: Record<string, string> = { ...(extra ?? {}) };
      const key = keyOverride !== undefined ? keyOverride : adminKeyRef.current;
      if (key) h['X-Admin-Key'] = key;
      return h;
    },
    [],
  );

  const handleUnauthorized = useCallback((showError: boolean) => {
    authGenRef.current += 1;
    requestGenRef.current += 1;
    try {
      sessionStorage.removeItem('aesh_admin_key');
    } catch {
      // Ignore storage errors
    }
    adminKeyRef.current = '';
    setAdminKey('');
    setAuth(null);
    setUnauthorized(true);
    setLoading(false);
    setBusyId(null);
    setUnlockError(showError ? '密钥无效或权限已过期，请重新输入管理员密钥' : null);
  }, []);

  const fetchAdminData = useCallback(
    async (options?: { keyOverride?: string; fromUnlock?: boolean }) => {
      const gen = ++requestGenRef.current;
      const activeKey = options?.keyOverride !== undefined ? options.keyOverride : adminKeyRef.current;
      const hadKeyAttempt = Boolean(options?.fromUnlock || activeKey);
      const showInUnlockCard = Boolean(options?.fromUnlock || unauthorizedRef.current);
      setLoading(true);
      setError(null);
      try {
        const headers = buildHeaders(undefined, activeKey);
        const [res, vfxRes] = await Promise.all([
          fetch('/api/admin/scripts', { headers }),
          fetch('/api/admin/vfx', { headers }),
        ]);
        if (!mountedRef.current || gen !== requestGenRef.current) return;
        if (res.status === 401 || vfxRes.status === 401) {
          handleUnauthorized(hadKeyAttempt);
          return;
        }
        const [data, vfxData] = (await Promise.all([
          res.json().catch(() => ({})),
          vfxRes.json().catch(() => ({})),
        ])) as [
          {
            auth?: AdminAuthInfo;
            stats?: AdminStats;
            scripts?: ScriptRecord[];
            error?: string;
          },
          {
            clips?: VfxClipRecord[];
            stats?: AdminVfxStats;
            error?: string;
          },
        ];
        if (!mountedRef.current || gen !== requestGenRef.current) return;
        if (!res.ok) throw new Error(data.error || '加载后台数据失败');
        setUnauthorized(false);
        setUnlockError(null);
        setAuth(data.auth ?? null);
        setStats(data.stats ?? null);
        setScripts(data.scripts ?? []);

        if (vfxRes.ok) {
          setVfxClips(vfxData.clips ?? []);
          setVfxStats(vfxData.stats ?? null);
        } else {
          setError(vfxData.error || `加载特效短片列表失败 (${vfxRes.status})`);
        }
      } catch (err) {
        if (!mountedRef.current || gen !== requestGenRef.current) return;
        const msg = err instanceof Error ? err.message : '加载失败';
        setError(msg);
        if (showInUnlockCard) {
          setUnlockError(msg);
        }
      } finally {
        if (mountedRef.current && gen === requestGenRef.current) {
          setLoading(false);
        }
      }
    },
    [buildHeaders, handleUnauthorized],
  );

  useEffect(() => {
    void fetchAdminData();
  }, [fetchAdminData]);

  const handleUnlock = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = keyInput.trim();
    if (!cleaned) return;
    try {
      sessionStorage.setItem('aesh_admin_key', cleaned);
    } catch {
      // Ignore storage errors
    }
    adminKeyRef.current = cleaned;
    setAdminKey(cleaned);
    setKeyInput('');
    setError(null);
    setUnlockError(null);
    void fetchAdminData({ keyOverride: cleaned, fromUnlock: true });
  };

  const handleLogout = () => {
    handleUnauthorized(false);
    setKeyInput('');
    setError(null);
  };

  const updateStatus = async (id: string, status: 'published' | 'flagged' | 'rejected') => {
    const authGen = authGenRef.current;
    setBusyId(id);
    setError(null);
    try {
      const res = await fetch(`/api/admin/scripts/${encodeURIComponent(id)}/status`, {
        method: 'PATCH',
        headers: buildHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ status }),
      });
      if (!mountedRef.current || authGen !== authGenRef.current) return;
      if (res.status === 401) {
        handleUnauthorized(true);
        return;
      }
      if (!res.ok) {
        const d = (await res.json().catch(() => ({}))) as { error?: string };
        if (!mountedRef.current || authGen !== authGenRef.current) return;
        throw new Error(d.error || '状态更新失败');
      }
      await fetchAdminData();
    } catch (err) {
      if (!mountedRef.current || authGen !== authGenRef.current) return;
      setError(err instanceof Error ? err.message : '操作失败');
    } finally {
      if (mountedRef.current && authGen === authGenRef.current) {
        setBusyId(null);
      }
    }
  };

  const reauditScript = async (id: string) => {
    const authGen = authGenRef.current;
    setBusyId(id);
    setError(null);
    try {
      const res = await fetch(`/api/scripts/${encodeURIComponent(id)}/reaudit`, {
        method: 'POST',
        headers: buildHeaders(),
      });
      if (!mountedRef.current || authGen !== authGenRef.current) return;
      if (res.status === 401) {
        handleUnauthorized(true);
        return;
      }
      if (!res.ok) {
        const d = (await res.json().catch(() => ({}))) as { error?: string };
        if (!mountedRef.current || authGen !== authGenRef.current) return;
        throw new Error(d.error || '重审失败');
      }
      await fetchAdminData();
    } catch (err) {
      if (!mountedRef.current || authGen !== authGenRef.current) return;
      setError(err instanceof Error ? err.message : '重审失败');
    } finally {
      if (mountedRef.current && authGen === authGenRef.current) {
        setBusyId(null);
      }
    }
  };

  const deleteScript = async (id: string, title: string) => {
    if (!window.confirm(`确定彻底删除「${title}」及其在 R2 中的所有附属文件吗？此操作不可撤销。`)) {
      return;
    }
    const authGen = authGenRef.current;
    setBusyId(id);
    setError(null);
    try {
      const res = await fetch(`/api/admin/scripts/${encodeURIComponent(id)}`, {
        method: 'DELETE',
        headers: buildHeaders(),
      });
      if (!mountedRef.current || authGen !== authGenRef.current) return;
      if (res.status === 401) {
        handleUnauthorized(true);
        return;
      }
      if (!res.ok) {
        const d = (await res.json().catch(() => ({}))) as { error?: string };
        if (!mountedRef.current || authGen !== authGenRef.current) return;
        throw new Error(d.error || '删除失败');
      }
      await fetchAdminData();
    } catch (err) {
      if (!mountedRef.current || authGen !== authGenRef.current) return;
      setError(err instanceof Error ? err.message : '删除失败');
    } finally {
      if (mountedRef.current && authGen === authGenRef.current) {
        setBusyId(null);
      }
    }
  };

  const updateVfxStatus = async (id: string, status: 'published' | 'hidden') => {
    const authGen = authGenRef.current;
    setBusyId(id);
    setError(null);
    try {
      const res = await fetch(`/api/admin/vfx/${encodeURIComponent(id)}/status`, {
        method: 'PATCH',
        headers: buildHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ status }),
      });
      if (!mountedRef.current || authGen !== authGenRef.current) return;
      if (res.status === 401) {
        handleUnauthorized(true);
        return;
      }
      if (!res.ok) {
        const d = (await res.json().catch(() => ({}))) as { error?: string };
        if (!mountedRef.current || authGen !== authGenRef.current) return;
        throw new Error(d.error || '更新特效短片状态失败');
      }
      await fetchAdminData();
    } catch (err) {
      if (!mountedRef.current || authGen !== authGenRef.current) return;
      setError(err instanceof Error ? err.message : '操作失败');
    } finally {
      if (mountedRef.current && authGen === authGenRef.current) {
        setBusyId(null);
      }
    }
  };

  const deleteVfxClip = async (id: string, title: string) => {
    if (!window.confirm(`确定彻底删除特效短片「${title}」及其 R2 视频文件吗？`)) return;
    const authGen = authGenRef.current;
    setBusyId(id);
    setError(null);
    try {
      const res = await fetch(`/api/admin/vfx/${encodeURIComponent(id)}`, {
        method: 'DELETE',
        headers: buildHeaders(),
      });
      if (!mountedRef.current || authGen !== authGenRef.current) return;
      if (res.status === 401) {
        handleUnauthorized(true);
        return;
      }
      if (!res.ok) {
        const d = (await res.json().catch(() => ({}))) as { error?: string };
        if (!mountedRef.current || authGen !== authGenRef.current) return;
        throw new Error(d.error || '删除特效短片失败');
      }
      await fetchAdminData();
    } catch (err) {
      if (!mountedRef.current || authGen !== authGenRef.current) return;
      setError(err instanceof Error ? err.message : '删除失败');
    } finally {
      if (mountedRef.current && authGen === authGenRef.current) {
        setBusyId(null);
      }
    }
  };

  const filtered = useMemo(() => {
    if (filter === 'all') return scripts;
    return scripts.filter((s) => s.status === filter);
  }, [scripts, filter]);

  return (
    <div className="min-h-screen bg-[#131317] text-[#e5e5ec] flex flex-col">
      <header className="h-14 px-5 border-b border-[#272731] bg-[#18181e] flex items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => onBackToStudio()}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#22222c] hover:bg-[#2d2d3a] border border-[#343442] px-3 py-1.5 text-xs text-[#d6d6e4] cursor-pointer"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            返回工作台
          </button>
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-[#6691ff]" />
            <h1 className="text-sm font-semibold text-white">AE Script Hub · 审核与安全管理后台</h1>
          </div>
        </div>

        <div className="flex items-center gap-2 text-xs">
          {auth && (
            <span className="px-2.5 py-1 rounded-full bg-[#131318] border border-[#2b2b38] font-mono text-[11px] text-[#9eb8ff]">
              认证方式：{auth.method} ({auth.actor})
            </span>
          )}
          {(!unauthorized || Boolean(adminKey)) && (
            <button
              type="button"
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#261c22] hover:bg-[#35232d] border border-rose-500/35 px-3 py-1.5 text-xs text-rose-200 cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" />
              退出管理 / 清除密钥
            </button>
          )}
          <button
            type="button"
            onClick={() => void fetchAdminData()}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#222536] hover:bg-[#2d324b] border border-[#374268] px-3 py-1.5 text-xs text-[#c5d7ff] cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            刷新
          </button>
        </div>
      </header>

      <main className="max-w-6xl w-full mx-auto p-5 space-y-5 flex-1">
        {unauthorized ? (
          <div className="max-w-md mx-auto mt-16 rounded-xl border border-[#323240] bg-[#1a1a21] p-6 space-y-4">
            <div className="flex items-center gap-2 text-white font-semibold text-sm">
              <KeyRound className="w-4 h-4 text-[#6691ff]" />
              管理员身份验证
            </div>
            <p className="text-xs text-[#9c9cb0] leading-relaxed">
              公网环境下管理后台默认拒绝未授权访问。推荐通过 <strong>Cloudflare Access</strong> 保护{' '}
              <code>/admin</code> 与 <code>/api/admin/*</code>；如配置了 <code>ADMIN_SECRET</code>，可在下方输入密钥进入：
            </p>
            {(unlockError || error) && (
              <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                {unlockError || error}
              </div>
            )}
            <form onSubmit={handleUnlock} className="space-y-3">
              <input
                type="password"
                value={keyInput}
                onChange={(e) => setKeyInput(e.target.value)}
                placeholder="输入 ADMIN_SECRET 管理员密钥"
                className="w-full rounded-md bg-[#111116] border border-[#333342] px-3 py-2 text-xs text-white focus:outline-none focus:border-[#4f7cff]"
              />
              <button
                type="submit"
                className="w-full rounded-md bg-[#4f7cff] hover:bg-[#3f6ef7] py-2 text-xs font-medium text-white cursor-pointer"
              >
                解锁管理后台
              </button>
            </form>
          </div>
        ) : (
          <>
            {/* KPI Stats */}
            {section === 'scripts' && stats && (
              <section className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                <div className="rounded-xl border border-[#282834] bg-[#18181f] p-3.5">
                  <p className="text-[11px] text-[#88889d]">总托管脚本</p>
                  <p className="text-xl font-bold text-white mt-1">{stats.total}</p>
                </div>
                <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/5 p-3.5">
                  <p className="text-[11px] text-emerald-300/80">已公开发布</p>
                  <p className="text-xl font-bold text-emerald-300 mt-1">{stats.published}</p>
                </div>
                <div className="rounded-xl border border-amber-500/25 bg-amber-500/5 p-3.5">
                  <p className="text-[11px] text-amber-300/80">待复核标红</p>
                  <p className="text-xl font-bold text-amber-300 mt-1">{stats.flagged}</p>
                </div>
                <div className="rounded-xl border border-rose-500/25 bg-rose-500/5 p-3.5">
                  <p className="text-[11px] text-rose-300/80">已下架隐藏</p>
                  <p className="text-xl font-bold text-rose-300 mt-1">{stats.rejected}</p>
                </div>
                <div className="rounded-xl border border-[#282834] bg-[#18181f] p-3.5">
                  <p className="text-[11px] text-[#88889d]">R2 占用体积</p>
                  <p className="text-xl font-bold text-[#a6c1ff] mt-1">{formatBytes(stats.totalBytes)}</p>
                </div>
              </section>
            )}
            {section === 'vfx' && vfxStats && (
              <section className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="rounded-xl border border-[#282834] bg-[#18181f] p-3.5">
                  <p className="text-[11px] text-[#88889d]">总特效短片</p>
                  <p className="text-xl font-bold text-white mt-1">{vfxStats.total}</p>
                </div>
                <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/5 p-3.5">
                  <p className="text-[11px] text-emerald-300/80">已公开发布</p>
                  <p className="text-xl font-bold text-emerald-300 mt-1">{vfxStats.published}</p>
                </div>
                <div className="rounded-xl border border-rose-500/25 bg-rose-500/5 p-3.5">
                  <p className="text-[11px] text-rose-300/80">已隐藏下架</p>
                  <p className="text-xl font-bold text-rose-300 mt-1">{vfxStats.hidden}</p>
                </div>
                <div className="rounded-xl border border-[#282834] bg-[#18181f] p-3.5">
                  <p className="text-[11px] text-[#88889d]">短片占用体积</p>
                  <p className="text-xl font-bold text-cyan-300 mt-1">{formatBytes(vfxStats.totalBytes)}</p>
                </div>
              </section>
            )}

            {error && (
              <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
                {error}
              </div>
            )}

            {/* Section Switcher: AE Scripts vs VFX Clips */}
            <div className="flex items-center justify-between flex-wrap gap-3">
              <div className="inline-flex rounded-lg bg-[#18181f] border border-[#2a2a36] p-1 text-xs">
                <button
                  type="button"
                  onClick={() => setSection('scripts')}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md cursor-pointer ${
                    section === 'scripts'
                      ? 'bg-[#262d47] text-white font-medium'
                      : 'text-[#9090a6] hover:text-white'
                  }`}
                >
                  <Layers className="w-3.5 h-3.5 text-[#6691ff]" />
                  AE 脚本审核 ({scripts.length})
                </button>
                <button
                  type="button"
                  onClick={() => setSection('vfx')}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md cursor-pointer ${
                    section === 'vfx'
                      ? 'bg-cyan-600/25 text-cyan-100 font-medium'
                      : 'text-[#9090a6] hover:text-white'
                  }`}
                >
                  <Film className="w-3.5 h-3.5 text-cyan-400" />
                  特效短片管理 ({vfxClips.length})
                </button>
              </div>
            </div>

            {section === 'scripts' ? (
              <>
                {/* Filter Bar */}
                <div className="flex items-center flex-wrap gap-2 text-xs">
              {(
                [
                  ['all', '全部'],
                  ['flagged', '待复核标红'],
                  ['published', '已发布'],
                  ['rejected', '已下架'],
                  ['auditing', '审毒中'],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setFilter(key)}
                  className={`px-3 py-1.5 rounded-md border transition-colors cursor-pointer ${
                    filter === key
                      ? 'bg-[#262d47] border-[#4f7cff] text-white'
                      : 'bg-[#18181f] border-[#2a2a36] text-[#9898ac] hover:text-white'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            {/* Scripts Moderation List */}
            <div className="rounded-xl border border-[#282834] bg-[#18181f] overflow-hidden divide-y divide-[#24242e]">
              {filtered.length === 0 ? (
                <div className="p-10 text-center text-xs text-[#7e7e92]">
                  {loading ? '正在加载 D1 托管记录...' : '当前筛选下暂无用户上传的脚本记录。'}
                </div>
              ) : (
                filtered.map((item) => {
                  const tier = item.aiAudit?.verdict ?? item.staticReport.classification;
                  const busy = busyId === item.id;
                  return (
                    <div
                      key={item.id}
                      className="p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4 hover:bg-[#1c1c24]/60 transition-colors"
                    >
                      <div className="space-y-1 min-w-0">
                        <div className="flex items-center flex-wrap gap-2">
                          <span className="text-sm font-semibold text-white">{item.title}</span>
                          <span className="font-mono text-[11px] text-[#8e8ea4] bg-[#121217] px-2 py-0.5 rounded border border-[#2a2a36]">
                            {item.filename} ({item.files?.length ?? 1} 文件 · {formatBytes(item.byteSize)})
                          </span>
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-medium border ${
                              item.status === 'published'
                                ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                                : item.status === 'flagged'
                                  ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
                                  : item.status === 'rejected'
                                    ? 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                                    : 'bg-sky-500/15 text-sky-300 border-sky-500/30'
                            }`}
                          >
                            状态：{item.status}
                          </span>
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#23232e] text-[10px] text-[#c8c8d8]">
                            {tier === 'safe' ? (
                              <ShieldCheck className="w-3 h-3 text-emerald-400" />
                            ) : tier === 'privileged' ? (
                              <Wrench className="w-3 h-3 text-amber-400" />
                            ) : (
                              <ShieldAlert className="w-3 h-3 text-rose-400" />
                            )}
                            评级：{tier} ({item.staticReport.score}/100)
                          </span>
                        </div>
                        <p className="text-xs text-[#9898ac]">
                          作者：{item.author} · 上传于 {new Date(item.createdAt).toLocaleString()} ·{' '}
                          {item.aiAudit?.summary || item.description || '无说明'}
                        </p>
                      </div>

                      <div className="flex items-center flex-wrap gap-1.5 shrink-0 text-[11px]">
                        <button
                          type="button"
                          onClick={() => onBackToStudio(item.id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-[#22222c] hover:bg-[#2f2f3d] border border-[#343444] text-[#d0d0e0] cursor-pointer"
                        >
                          <ExternalLink className="w-3 h-3" />
                          预览
                        </button>
                        {item.status !== 'published' && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void updateStatus(item.id, 'published')}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-emerald-200 cursor-pointer disabled:opacity-50"
                          >
                            <CheckCircle2 className="w-3 h-3" />
                            放行发布
                          </button>
                        )}
                        {item.status !== 'flagged' && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void updateStatus(item.id, 'flagged')}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-amber-200 cursor-pointer disabled:opacity-50"
                          >
                            <Flag className="w-3 h-3" />
                            标红复核
                          </button>
                        )}
                        {item.status !== 'rejected' && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void updateStatus(item.id, 'rejected')}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-orange-500/15 hover:bg-orange-500/25 border border-orange-500/35 text-orange-200 cursor-pointer disabled:opacity-50"
                          >
                            <EyeOff className="w-3 h-3" />
                            下架隐藏
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void reauditScript(item.id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-[#242838] hover:bg-[#313850] border border-[#3b4568] text-[#b2c7ff] cursor-pointer disabled:opacity-50"
                        >
                          <RefreshCw className={`w-3 h-3 ${busy ? 'animate-spin' : ''}`} />
                          重审
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => void deleteScript(item.id, item.title)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-rose-500/15 hover:bg-rose-500/30 border border-rose-500/40 text-rose-200 cursor-pointer disabled:opacity-50"
                        >
                          <Trash2 className="w-3 h-3" />
                          彻底删除
                        </button>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
              </>
            ) : (
              <div className="rounded-xl border border-[#282834] bg-[#18181f] overflow-hidden divide-y divide-[#24242e]">
                {vfxClips.length === 0 ? (
                  <div className="p-10 text-center text-xs text-[#7e7e92]">
                    暂无用户上传的特效短片记录。
                  </div>
                ) : (
                  vfxClips.map((clip) => {
                    const busy = busyId === clip.id;
                    return (
                      <div
                        key={clip.id}
                        className="p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4 hover:bg-[#1c1c24]/60 transition-colors"
                      >
                        <div className="space-y-1 min-w-0">
                          <div className="flex items-center flex-wrap gap-2">
                            <span className="text-sm font-semibold text-white">{clip.title}</span>
                            <span className="font-mono text-[11px] text-[#8e8ea4] bg-[#121217] px-2 py-0.5 rounded border border-[#2a2a36]">
                              {clip.width}×{clip.height} · {clip.durationSec.toFixed(1)}s · {formatBytes(clip.byteSize)}
                            </span>
                            <span
                              className={`px-2 py-0.5 rounded text-[10px] font-medium border ${
                                clip.status === 'published'
                                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                                  : 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                              }`}
                            >
                              状态：{clip.status}
                            </span>
                          </div>
                          <p className="text-xs text-[#9898ac]">
                            分享者：{clip.author} · 标签：{clip.tags.map((t) => `#${t}`).join(' ')} · 下载 {clip.downloadsCount}
                          </p>
                        </div>

                        <div className="flex items-center flex-wrap gap-1.5 shrink-0 text-[11px]">
                          {clip.status !== 'published' ? (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => void updateVfxStatus(clip.id, 'published')}
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-emerald-200 cursor-pointer disabled:opacity-50"
                            >
                              <CheckCircle2 className="w-3 h-3" />
                              恢复显示
                            </button>
                          ) : (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => void updateVfxStatus(clip.id, 'hidden')}
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-orange-500/15 hover:bg-orange-500/25 border border-orange-500/35 text-orange-200 cursor-pointer disabled:opacity-50"
                            >
                              <EyeOff className="w-3 h-3" />
                              下架隐藏
                            </button>
                          )}
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void deleteVfxClip(clip.id, clip.title)}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-rose-500/15 hover:bg-rose-500/30 border border-rose-500/40 text-rose-200 cursor-pointer disabled:opacity-50"
                          >
                            <Trash2 className="w-3 h-3" />
                            彻底删除
                          </button>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            )}
          </>
        )}
      </main>
    </div>
  );
};
