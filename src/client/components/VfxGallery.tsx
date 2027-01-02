import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Download,
  Film,
  Heart,
  Layers,
  Play,
  RefreshCw,
  Search,
  Sparkles,
  Tag,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import type { VfxBlendHint, VfxClipRecord } from '../../shared/types.ts';
import { VFX_BLEND_META, VFX_MAX_BYTES, VFX_MAX_DURATION_SEC } from '../../shared/vfx-utils.ts';
import { getLocalManageToken, saveLocalManageToken } from './AuthorManageModal.tsx';
import { ManageTokenBanner } from './StudioHeader.tsx';
import { VfxUploadModal } from './VfxUploadModal.tsx';

interface VfxGalleryProps {
  turnstileSiteKey: string;
  onUseInSandbox: (clip: VfxClipRecord) => void;
}

type VfxSort = 'newest' | 'downloads' | 'likes';

function formatBytes(n: number): string {
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

const VfxCard: React.FC<{
  clip: VfxClipRecord;
  liked: boolean;
  canDelete: boolean;
  onLike: () => void;
  onTagClick: (tag: string) => void;
  onInspect: () => void;
  onUseInSandbox: () => void;
  onDelete: () => void;
}> = ({ clip, liked, canDelete, onLike, onTagClick, onInspect, onUseInSandbox, onDelete }) => {
  const [hovering, setHovering] = useState(false);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const blendMeta = VFX_BLEND_META[clip.blendHint] ?? VFX_BLEND_META.screen_add;
  const videoUrl = `/api/vfx/${encodeURIComponent(clip.id)}/video`;
  const posterUrl = clip.hasPoster ? `/api/vfx/${encodeURIComponent(clip.id)}/poster` : undefined;

  useEffect(() => {
    const vid = videoRef.current;
    if (!vid) return;
    if (hovering) {
      vid.play().catch(() => {});
    } else {
      vid.pause();
      vid.currentTime = 0;
    }
  }, [hovering]);

  return (
    <div className="rounded-xl border border-[#282834] bg-[#18181f] hover:border-[#3b4764] transition-colors overflow-hidden flex flex-col">
      {/* Hover-to-play 16:9 preview */}
      <div
        onMouseEnter={() => setHovering(true)}
        onMouseLeave={() => setHovering(false)}
        onClick={onInspect}
        className="relative aspect-video bg-[#0c0c10] overflow-hidden cursor-pointer group"
      >
        {hovering ? (
          <video
            ref={videoRef}
            src={videoUrl}
            poster={posterUrl}
            muted
            loop
            playsInline
            className="w-full h-full object-cover"
          />
        ) : posterUrl ? (
          <img
            src={posterUrl}
            alt={clip.title}
            loading="lazy"
            className="w-full h-full object-cover group-hover:scale-[1.02] transition-transform"
          />
        ) : (
          <div className="w-full h-full flex flex-col items-center justify-center text-[#5e5e74] gap-1">
            <Film className="w-7 h-7" />
            <span className="text-[10px]">悬停播放预览</span>
          </div>
        )}

        {!hovering && (
          <div className="absolute inset-0 bg-gradient-to-t from-black/70 via-transparent to-black/30 flex items-center justify-center opacity-80 group-hover:opacity-100 transition-opacity">
            <span className="w-9 h-9 rounded-full bg-black/55 border border-white/25 flex items-center justify-center text-white">
              <Play className="w-4 h-4 ml-0.5 fill-current" />
            </span>
          </div>
        )}

        <div className="absolute top-2 left-2 flex items-center gap-1">
          <span className={`px-1.5 py-0.5 rounded border text-[10px] font-medium backdrop-blur-xs ${blendMeta.badgeClass}`}>
            {blendMeta.shortLabel}
          </span>
        </div>

        <div className="absolute bottom-2 right-2 flex items-center gap-1 font-mono text-[10px]">
          <span className="px-1.5 py-0.5 rounded bg-black/70 text-[#e4e4f0]">
            {clip.durationSec.toFixed(1)}s
          </span>
          <span className="px-1.5 py-0.5 rounded bg-black/70 text-[#9cb8ff]">
            {clip.height >= 1080 ? '1080p' : `${clip.width}×${clip.height}`}
          </span>
        </div>
      </div>

      {/* Metadata & tags */}
      <div className="p-3 flex-1 flex flex-col gap-2">
        <div className="min-w-0">
          <h3 className="text-xs font-semibold text-white truncate" title={clip.title}>
            {clip.title}
          </h3>
          <p className="text-[11px] text-[#84849a] truncate mt-0.5">
            {clip.author} · {formatBytes(clip.byteSize)}
            {clip.description ? ` · ${clip.description}` : ''}
          </p>
        </div>

        <div className="flex flex-wrap gap-1">
          {clip.tags.map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => onTagClick(t)}
              className="px-1.5 py-0.5 rounded bg-[#212331] hover:bg-cyan-500/20 text-[10px] text-[#a4b8dc] hover:text-cyan-200 cursor-pointer transition-colors"
            >
              #{t}
            </button>
          ))}
        </div>

        <div className="mt-auto pt-2 border-t border-[#24242f] flex items-center justify-between gap-1.5 text-[11px]">
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={onLike}
              className={`inline-flex items-center gap-1 px-2 py-1 rounded border cursor-pointer transition-colors ${
                liked
                  ? 'bg-rose-500/15 border-rose-500/40 text-rose-300'
                  : 'bg-[#20202a] hover:bg-[#2a2a38] border-[#30303f] text-[#bdbdce]'
              }`}
              title="点赞"
            >
              <Heart className={`w-3 h-3 ${liked ? 'fill-rose-400 text-rose-400' : ''}`} />
              <span className="font-mono text-[10px]">{clip.likesCount}</span>
            </button>
            {canDelete && (
              <button
                type="button"
                onClick={onDelete}
                className="p-1 rounded bg-[#20202a] hover:bg-rose-500/20 border border-[#30303f] text-[#9898ae] hover:text-rose-300 cursor-pointer"
                title="凭作者管理口令删除"
              >
                <Trash2 className="w-3 h-3" />
              </button>
            )}
          </div>

          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={onUseInSandbox}
              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#222a3d] hover:bg-[#2d3852] border border-[#3b4e78] text-[#9ec0ff] cursor-pointer"
              title="将此短片注入 AE 脚本工作台的视频素材槽，立即实时试叠"
            >
              <Layers className="w-3 h-3" />
              试叠
            </button>
            <a
              href={`/api/vfx/${encodeURIComponent(clip.id)}/download`}
              className="inline-flex items-center gap-1 px-2 py-1 rounded bg-cyan-600/20 hover:bg-cyan-600/35 border border-cyan-500/40 text-cyan-200"
              title={`下载 ${clip.filename}（已下载 ${clip.downloadsCount} 次）`}
            >
              <Download className="w-3 h-3" />
              <span>{clip.downloadsCount > 0 ? clip.downloadsCount : '下载'}</span>
            </a>
          </div>
        </div>
      </div>
    </div>
  );
};

export const VfxGallery: React.FC<VfxGalleryProps> = ({ turnstileSiteKey, onUseInSandbox }) => {
  const [clips, setClips] = useState<VfxClipRecord[]>([]);
  const [allTags, setAllTags] = useState<{ tag: string; count: number }[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState('');
  const [selectedTags, setSelectedTags] = useState<string[]>([]);
  const [blendFilter, setBlendFilter] = useState<'all' | VfxBlendHint>('all');
  const [sortBy, setSortBy] = useState<VfxSort>('newest');
  const [uploadOpen, setUploadOpen] = useState(false);
  const [inspectClip, setInspectClip] = useState<VfxClipRecord | null>(null);
  const [simulateOverlayBg, setSimulateOverlayBg] = useState(true);
  const [freshToken, setFreshToken] = useState<{ id: string; title: string; token: string } | null>(null);
  const [copiedToken, setCopiedToken] = useState(false);
  const [likedIds, setLikedIds] = useState<Record<string, boolean>>(() => {
    try {
      return JSON.parse(localStorage.getItem('aesh_vfx_liked_ids') || '{}') as Record<string, boolean>;
    } catch {
      return {};
    }
  });

  const loadClips = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/vfx');
      if (!res.ok) return;
      const data = (await res.json()) as {
        clips: VfxClipRecord[];
        allTags: { tag: string; count: number }[];
      };
      setClips(data.clips ?? []);
      setAllTags(data.allTags ?? []);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadClips();
  }, [loadClips]);

  const toggleTagFilter = (tag: string) => {
    setSelectedTags((prev) =>
      prev.includes(tag) ? prev.filter((t) => t !== tag) : [...prev, tag],
    );
  };

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = clips.filter((c) => {
      if (blendFilter !== 'all' && c.blendHint !== blendFilter) return false;
      if (selectedTags.length > 0 && !selectedTags.every((t) => c.tags.includes(t))) return false;
      if (q) {
        const hit =
          c.title.toLowerCase().includes(q) ||
          c.description.toLowerCase().includes(q) ||
          c.author.toLowerCase().includes(q) ||
          c.tags.some((t) => t.toLowerCase().includes(q));
        if (!hit) return false;
      }
      return true;
    });

    if (sortBy === 'downloads') return [...list].sort((a, b) => b.downloadsCount - a.downloadsCount);
    if (sortBy === 'likes') return [...list].sort((a, b) => b.likesCount - a.likesCount);
    return list;
  }, [clips, query, selectedTags, blendFilter, sortBy]);

  const handleLike = async (id: string) => {
    const res = await fetch(`/api/vfx/${encodeURIComponent(id)}/like`, { method: 'POST' });
    if (!res.ok) return;
    const data = (await res.json()) as { likesCount: number };
    setClips((prev) => prev.map((c) => (c.id === id ? { ...c, likesCount: data.likesCount } : c)));
    setLikedIds((prev) => {
      const next = { ...prev, [id]: true };
      try {
        localStorage.setItem('aesh_vfx_liked_ids', JSON.stringify(next));
      } catch {
        // Ignore storage error
      }
      return next;
    });
  };

  const handleDelete = async (clip: VfxClipRecord) => {
    const token = getLocalManageToken(`vfx:${clip.id}`);
    if (!token) return;
    if (!window.confirm(`确定删除特效短片「${clip.title}」吗？`)) return;
    const res = await fetch(`/api/vfx/${encodeURIComponent(clip.id)}`, {
      method: 'DELETE',
      headers: { 'X-Manage-Token': token },
    });
    if (res.ok) {
      setClips((prev) => prev.filter((c) => c.id !== clip.id));
      void loadClips();
    }
  };

  return (
    <div className="max-w-7xl w-full mx-auto p-4 sm:p-5 space-y-4 flex-1">
      {freshToken && (
        <ManageTokenBanner
          title={freshToken.title}
          token={freshToken.token}
          copied={copiedToken}
          onCopy={async () => {
            await navigator.clipboard.writeText(freshToken.token).catch(() => {});
            setCopiedToken(true);
            setTimeout(() => setCopiedToken(false), 1800);
          }}
          onDismiss={() => setFreshToken(null)}
        />
      )}

      {/* Hero Banner */}
      <section className="rounded-xl border border-[#2a3146] bg-gradient-to-r from-[#171c2b] via-[#181924] to-[#17212b] p-4 sm:p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1 max-w-2xl">
          <div className="inline-flex items-center gap-1.5 text-cyan-300 text-xs font-semibold">
            <Sparkles className="w-4 h-4" />
            <span>翻唱二创 · AE 特效短片素材库（VFX Clips）</span>
          </div>
          <p className="text-xs text-[#a4acc4] leading-relaxed">
            专为歌切 PV / 翻唱二创整理的轻量叠加特效短片（限 ≤ {VFX_MAX_DURATION_SEC} 秒 · ≤{' '}
            {Math.round(VFX_MAX_BYTES / (1024 * 1024))} MB）。鼠标悬停即可循环预览，支持按标签组合筛选、一键下载或直接带入 AE 脚本沙箱试叠。
          </p>
        </div>

        <button
          type="button"
          onClick={() => setUploadOpen(true)}
          className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 px-4 py-2 text-xs font-medium text-white shadow-md transition-colors cursor-pointer shrink-0"
        >
          <Upload className="w-4 h-4" />
          分享特效短片 (≤{VFX_MAX_DURATION_SEC}s)
        </button>
      </section>

      {/* Search, Blend Filter, Sort, and Dynamic Tag Bar */}
      <section className="rounded-xl border border-[#282834] bg-[#18181f] p-3.5 space-y-3 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="w-3.5 h-3.5 text-[#707084] absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="搜索特效短片名称、标签或分享者..."
              className="w-full rounded-md bg-[#111116] border border-[#2d2d3b] pl-8 pr-3 py-1.5 text-xs text-white placeholder:text-[#66667a] focus:outline-none focus:border-cyan-400"
            />
          </div>

          <div className="flex items-center gap-1 flex-wrap">
            {(
              [
                ['all', '全部用法'],
                ['screen_add', '黑底 Screen/Add'],
                ['luma_matte', 'Luma 遮罩'],
                ['alpha', '透明 Alpha'],
                ['normal', '常规素材'],
              ] as const
            ).map(([k, label]) => (
              <button
                key={k}
                type="button"
                onClick={() => setBlendFilter(k)}
                className={`px-2.5 py-1.5 rounded-md border text-[11px] cursor-pointer transition-colors ${
                  blendFilter === k
                    ? 'bg-[#232d42] border-cyan-400/70 text-cyan-100'
                    : 'bg-[#131318] border-[#292935] text-[#9090a6] hover:text-white'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as VfxSort)}
            className="rounded-md bg-[#111116] border border-[#2d2d3b] px-2.5 py-1.5 text-[11px] text-[#d6d6e4]"
          >
            <option value="newest">最新上传</option>
            <option value="downloads">最多下载</option>
            <option value="likes">最多点赞</option>
          </select>
        </div>

        {/* Dynamic Tag Cloud */}
        {allTags.length > 0 && (
          <div className="flex items-center flex-wrap gap-1.5 pt-2 border-t border-[#23232e]">
            <span className="inline-flex items-center gap-1 text-[11px] text-[#808096] mr-1">
              <Tag className="w-3 h-3" />
              标签筛选:
            </span>
            {allTags.map(({ tag, count }) => {
              const active = selectedTags.includes(tag);
              return (
                <button
                  key={tag}
                  type="button"
                  onClick={() => toggleTagFilter(tag)}
                  className={`px-2 py-0.5 rounded-full text-[11px] border cursor-pointer transition-colors ${
                    active
                      ? 'bg-cyan-500/25 border-cyan-400 text-cyan-100'
                      : 'bg-[#131319] border-[#2a2a36] text-[#9a9ab0] hover:text-white'
                  }`}
                >
                  #{tag} <span className="opacity-65 font-mono text-[10px]">{count}</span>
                </button>
              );
            })}
            {(selectedTags.length > 0 || blendFilter !== 'all' || query) && (
              <button
                type="button"
                onClick={() => {
                  setSelectedTags([]);
                  setBlendFilter('all');
                  setQuery('');
                }}
                className="inline-flex items-center gap-0.5 px-2 py-0.5 rounded-full text-[11px] text-amber-200 hover:bg-amber-500/15 cursor-pointer"
              >
                <X className="w-3 h-3" />
                清空筛选
              </button>
            )}
          </div>
        )}
      </section>

      {/* Grid */}
      {loading ? (
        <div className="flex items-center justify-center gap-2 py-16 text-xs text-[#8a8aa0]">
          <RefreshCw className="w-4 h-4 animate-spin text-cyan-400" />
          <span>正在加载特效短片库...</span>
        </div>
      ) : filtered.length === 0 ? (
        <div className="rounded-xl border border-dashed border-[#2f2f3d] bg-[#16161d] p-12 text-center space-y-3">
          <Film className="w-8 h-8 text-[#64647a] mx-auto" />
          <div className="space-y-1">
            <p className="text-sm font-medium text-[#d8d8e6]">
              {clips.length === 0 ? '特效短片库还是空的' : '没有符合当前标签/关键词的特效短片'}
            </p>
            <p className="text-xs text-[#828298]">
              {clips.length === 0
                ? '欢迎上传第一段翻唱二创常用的粒子/星光/花瓣/水墨特效短片（≤20秒），并打上分类标签方便 DD 们直接取用！'
                : '试试取消部分筛选标签，或点击右上角分享新的特效短片。'}
            </p>
          </div>
          {clips.length === 0 && (
            <button
              type="button"
              onClick={() => setUploadOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-md bg-cyan-600 hover:bg-cyan-500 px-4 py-2 text-xs font-medium text-white cursor-pointer"
            >
              <Upload className="w-3.5 h-3.5" />
              上传第一段特效短片
            </button>
          )}
        </div>
      ) : (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">
          {filtered.map((clip) => (
            <VfxCard
              key={clip.id}
              clip={clip}
              liked={Boolean(likedIds[clip.id])}
              canDelete={Boolean(getLocalManageToken(`vfx:${clip.id}`))}
              onLike={() => void handleLike(clip.id)}
              onTagClick={(t) => {
                if (!selectedTags.includes(t)) setSelectedTags((prev) => [...prev, t]);
              }}
              onInspect={() => setInspectClip(clip)}
              onUseInSandbox={() => onUseInSandbox(clip)}
              onDelete={() => void handleDelete(clip)}
            />
          ))}
        </div>
      )}

      {/* Quick Preview Modal with Live Blend Simulation */}
      {inspectClip && (() => {
        const inspectBlendMeta = VFX_BLEND_META[inspectClip.blendHint] ?? VFX_BLEND_META.screen_add;
        return (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="w-full max-w-2xl rounded-xl border border-[#343442] bg-[#1a1a22] shadow-2xl overflow-hidden text-xs">
            <div className="flex items-center justify-between px-4 py-3 border-b border-[#2a2a36] bg-[#14141a]">
              <div className="flex items-center gap-2 min-w-0">
                <Film className="w-4 h-4 text-cyan-400 shrink-0" />
                <span className="font-semibold text-white truncate">{inspectClip.title}</span>
                <span className="font-mono text-[10px] text-[#8e8ea4]">
                  {inspectClip.width}×{inspectClip.height} · {inspectClip.durationSec.toFixed(1)}s
                </span>
              </div>
              <button
                type="button"
                onClick={() => setInspectClip(null)}
                className="text-[#8e8ea4] hover:text-white cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-4 space-y-3">
              <div
                className="relative aspect-video rounded-lg overflow-hidden border border-[#2d2d3b]"
                style={{
                  background:
                    simulateOverlayBg && inspectClip.blendHint === 'screen_add'
                      ? 'linear-gradient(135deg, #1b2845 0%, #3d2c5e 50%, #1c3b4d 100%)'
                      : '#000000',
                }}
              >
                <video
                  src={`/api/vfx/${encodeURIComponent(inspectClip.id)}/video`}
                  controls
                  autoPlay
                  loop
                  muted
                  playsInline
                  className="w-full h-full object-contain"
                  style={{
                    mixBlendMode:
                      simulateOverlayBg && inspectClip.blendHint === 'screen_add' ? 'screen' : 'normal',
                  }}
                />
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 flex-wrap">
                  <span
                    className={`px-2 py-0.5 rounded border text-[11px] ${inspectBlendMeta.badgeClass}`}
                  >
                    {inspectBlendMeta.label}
                  </span>
                  {inspectClip.blendHint === 'screen_add' && (
                    <label className="inline-flex items-center gap-1.5 text-[11px] text-[#c0c8e0] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={simulateOverlayBg}
                        onChange={(e) => setSimulateOverlayBg(e.target.checked)}
                        className="accent-cyan-400"
                      />
                      模拟滤色叠加效果 (Screen)
                    </label>
                  )}
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      const chosen = inspectClip;
                      setInspectClip(null);
                      onUseInSandbox(chosen);
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-[#25304a] hover:bg-[#314063] border border-[#445c94] text-[#b4ceff] cursor-pointer"
                  >
                    <Layers className="w-3.5 h-3.5" />
                    带入 AE 脚本画布试叠
                  </button>
                  <a
                    href={`/api/vfx/${encodeURIComponent(inspectClip.id)}/download`}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-cyan-600 hover:bg-cyan-500 text-white font-medium"
                  >
                    <Download className="w-3.5 h-3.5" />
                    下载原片 ({formatBytes(inspectClip.byteSize)})
                  </a>
                </div>
              </div>

              <div className="rounded-lg bg-[#121218] border border-[#272733] p-3 space-y-1 text-[11px] text-[#a4a4ba]">
                <p className="text-cyan-200 font-medium">AE 导入用法提示：</p>
                <p>{inspectBlendMeta.aeTip}</p>
                {inspectClip.description && <p className="text-[#d0d0e0] pt-1">作者备注：{inspectClip.description}</p>}
              </div>
            </div>
          </div>
        </div>
        );
      })()}

      <VfxUploadModal
        open={uploadOpen}
        turnstileSiteKey={turnstileSiteKey}
        onClose={() => setUploadOpen(false)}
        onUploaded={(clip, manageToken) => {
          setClips((prev) => [clip, ...prev]);
          if (manageToken) {
            saveLocalManageToken(`vfx:${clip.id}`, manageToken);
            setFreshToken({ id: clip.id, title: clip.title, token: manageToken });
            setCopiedToken(false);
          }
          void loadClips();
        }}
      />
    </div>
  );
};
