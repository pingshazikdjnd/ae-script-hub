import React, { useEffect, useRef, useState } from 'react';
import { Film, Plus, Sparkles, Tag, Upload, X } from 'lucide-react';
import type { VfxBlendHint, VfxClipRecord } from '../../shared/types.ts';
import {
  normalizeVfxTags,
  validateVfxUploadMeta,
  VFX_BLEND_META,
  VFX_MAX_BYTES,
  VFX_MAX_DURATION_SEC,
  VFX_MAX_POSTER_BYTES,
  VFX_MAX_TAGS,
  VFX_PRESET_TAGS,
} from '../../shared/vfx-utils.ts';
import { TurnstileWidget } from './TurnstileWidget.tsx';

interface VfxUploadModalProps {
  open: boolean;
  turnstileSiteKey: string;
  onClose: () => void;
  onUploaded: (clip: VfxClipRecord, manageToken?: string) => void;
}

interface ProbedVideo {
  file: File;
  previewUrl: string;
  durationSec: number;
  width: number;
  height: number;
  posterBlob: Blob | null;
}

const VIDEO_PROBE_OVERALL_TIMEOUT_MS = 8000;

async function probeVideoAndCapturePoster(file: File): Promise<ProbedVideo> {
  const previewUrl = URL.createObjectURL(file);
  return new Promise((resolve, reject) => {
    const video = document.createElement('video');
    video.preload = 'auto';
    video.muted = true;
    video.playsInline = true;

    let settled = false;
    let seekTimeout: ReturnType<typeof setTimeout> | null = null;

    const cleanupVideo = () => {
      clearTimeout(overallTimeout);
      if (seekTimeout !== null) {
        clearTimeout(seekTimeout);
        seekTimeout = null;
      }
      video.onloadedmetadata = null;
      video.onseeked = null;
      video.onerror = null;
      try {
        video.pause();
      } catch {
        // Ignore pause errors on detached/mock elements
      }
      video.removeAttribute('src');
      try {
        video.load();
      } catch {
        // Ignore load errors on detached/mock elements
      }
    };

    const finish = (posterBlob: Blob | null, dur: number, w: number, h: number) => {
      if (settled) return;
      settled = true;
      cleanupVideo();
      const safePoster = posterBlob && posterBlob.size <= VFX_MAX_POSTER_BYTES ? posterBlob : null;
      resolve({ file, previewUrl, durationSec: dur, width: w, height: h, posterBlob: safePoster });
    };

    const fail = (msg: string) => {
      if (settled) return;
      settled = true;
      cleanupVideo();
      URL.revokeObjectURL(previewUrl);
      reject(new Error(msg));
    };

    const overallTimeout = setTimeout(() => {
      fail('解析视频元数据超时，请确认文件完整且为浏览器支持的 .mp4 / .webm 编码');
    }, VIDEO_PROBE_OVERALL_TIMEOUT_MS);

    video.onerror = () => fail('无法解析该视频，请确认是浏览器支持的 .mp4 / .webm 编码（如 H.264 / VP9）');

    video.onloadedmetadata = () => {
      const dur = Number.isFinite(video.duration) ? video.duration : 0;
      const w = video.videoWidth || 1920;
      const h = video.videoHeight || 1080;
      const targetSec = Math.min(Math.max(0.1, dur * 0.35), Math.max(0.1, dur - 0.1), 1.5);

      seekTimeout = setTimeout(() => finish(null, dur, w, h), 2500);
      video.onseeked = () => {
        if (seekTimeout !== null) {
          clearTimeout(seekTimeout);
          seekTimeout = null;
        }
        try {
          const canvas = document.createElement('canvas');
          const scale = Math.min(1, 640 / w, 640 / h);
          canvas.width = Math.max(1, Math.round(w * scale));
          canvas.height = Math.max(1, Math.round(h * scale));
          const ctx = canvas.getContext('2d');
          if (ctx) {
            ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
            canvas.toBlob(
              (blob) => finish(blob, dur, w, h),
              'image/jpeg',
              0.82,
            );
            return;
          }
        } catch {
          // Non-fatal fallback
        }
        finish(null, dur, w, h);
      };
      try {
        video.currentTime = targetSec;
      } catch {
        if (seekTimeout !== null) {
          clearTimeout(seekTimeout);
          seekTimeout = null;
        }
        finish(null, dur, w, h);
      }
    };

    try {
      video.src = previewUrl;
    } catch {
      fail('无法加载该视频文件');
    }
  });
}

export const VfxUploadModal: React.FC<VfxUploadModalProps> = ({
  open,
  turnstileSiteKey,
  onClose,
  onUploaded,
}) => {
  const [probed, setProbed] = useState<ProbedVideo | null>(null);
  const [probing, setProbing] = useState(false);
  const [title, setTitle] = useState('');
  const [author, setAuthor] = useState('');
  const [description, setDescription] = useState('');
  const [blendHint, setBlendHint] = useState<VfxBlendHint>('screen_add');
  const [tags, setTags] = useState<string[]>(['粒子星光']);
  const [customTagInput, setCustomTagInput] = useState('');
  const [turnstileToken, setTurnstileToken] = useState('');
  const [turnstileResetNonce, setTurnstileResetNonce] = useState(0);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const probeSeqRef = useRef(0);
  const previewUrlRef = useRef<string | null>(null);
  const mountedRef = useRef(true);
  const openRef = useRef(open);
  openRef.current = open;

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      probeSeqRef.current++;
      if (previewUrlRef.current) {
        URL.revokeObjectURL(previewUrlRef.current);
        previewUrlRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    if (!open) {
      probeSeqRef.current++;
      setProbing(false);
      if (previewUrlRef.current) {
        URL.revokeObjectURL(previewUrlRef.current);
        previewUrlRef.current = null;
      }
      setProbed(null);
    }
  }, [open]);

  if (!open) return null;

  const handleFilePick = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    const seq = ++probeSeqRef.current;
    setError(null);
    setProbing(true);
    try {
      const result = await probeVideoAndCapturePoster(file);
      if (seq !== probeSeqRef.current || !mountedRef.current || !openRef.current) {
        URL.revokeObjectURL(result.previewUrl);
        return;
      }
      const check = validateVfxUploadMeta({
        filename: file.name,
        byteSize: file.size,
        durationSec: result.durationSec,
      });
      if (!check.ok) {
        URL.revokeObjectURL(result.previewUrl);
        setError(check.error || '视频不符合上传限制');
        return;
      }
      if (previewUrlRef.current && previewUrlRef.current !== result.previewUrl) {
        URL.revokeObjectURL(previewUrlRef.current);
      }
      previewUrlRef.current = result.previewUrl;
      setProbed(result);
      if (!title.trim()) {
        setTitle(file.name.replace(/\.[^.]+$/, ''));
      }
    } catch (err) {
      if (seq === probeSeqRef.current && mountedRef.current) {
        setError(err instanceof Error ? err.message : '读取视频元数据失败');
      }
    } finally {
      if (seq === probeSeqRef.current && mountedRef.current) {
        setProbing(false);
      }
    }
  };

  const togglePresetTag = (tag: string) => {
    setTags((prev) => {
      if (prev.includes(tag)) return prev.filter((t) => t !== tag);
      if (prev.length >= VFX_MAX_TAGS) return prev;
      return [...prev, tag];
    });
  };

  const commitCustomTags = () => {
    if (!customTagInput.trim()) return;
    setTags((prev) => normalizeVfxTags([...prev, ...normalizeVfxTags(customTagInput)]));
    setCustomTagInput('');
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!probed) {
      setError('请先选择一个特效短片视频文件（≤ 20 秒，≤ 15 MB）。');
      return;
    }
    const trimmedTitle = title.trim();
    if (!trimmedTitle) {
      setError('请填写短片名称。');
      return;
    }
    const mergedTags = normalizeVfxTags([...tags, ...normalizeVfxTags(customTagInput)]);
    if (mergedTags.length === 0) {
      setError('请至少选择或手动输入 1 个分类标签，方便大家筛选。');
      return;
    }
    if (turnstileSiteKey && !turnstileToken) {
      setError('请先完成人机验证。');
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const fd = new FormData();
      fd.append('video', probed.file);
      if (probed.posterBlob) {
        fd.append('poster', new File([probed.posterBlob], 'poster.jpg', { type: 'image/jpeg' }));
      }
      fd.append('title', trimmedTitle);
      fd.append('author', author.trim() || 'Anonymous');
      fd.append('description', description.trim());
      fd.append('blendHint', blendHint);
      fd.append('tags', mergedTags.join(','));
      fd.append('durationSec', String(probed.durationSec));
      fd.append('width', String(probed.width));
      fd.append('height', String(probed.height));
      if (turnstileToken) fd.append('turnstileToken', turnstileToken);

      const res = await fetch('/api/vfx', { method: 'POST', body: fd });
      const data = (await res.json().catch(() => ({}))) as {
        clip?: VfxClipRecord;
        manageToken?: string;
        error?: string;
      };
      if (!res.ok || !data.clip) {
        throw new Error(data.error || `上传失败 (${res.status})`);
      }

      onUploaded(data.clip, data.manageToken);
      if (previewUrlRef.current) {
        URL.revokeObjectURL(previewUrlRef.current);
        previewUrlRef.current = null;
      }
      setProbed(null);
      setTitle('');
      setAuthor('');
      setDescription('');
      setTags(['粒子星光']);
      setCustomTagInput('');
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : '上传失败');
    } finally {
      setSubmitting(false);
      setTurnstileToken('');
      setTurnstileResetNonce((n) => n + 1);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex items-center justify-center p-4">
      <div className="w-full max-w-2xl rounded-xl border border-[#343442] bg-[#1b1b21] shadow-2xl overflow-hidden flex flex-col max-h-[92vh]">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-[#2b2b36] bg-[#16161b]">
          <div className="flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-white">
              上传翻唱二创特效短片（限 ≤ {VFX_MAX_DURATION_SEC} 秒 · ≤ {Math.round(VFX_MAX_BYTES / (1024 * 1024))} MB）
            </h2>
          </div>
          <button type="button" onClick={onClose} className="text-[#8e8ea0] hover:text-white cursor-pointer">
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-5 space-y-4 overflow-y-auto text-xs">
          {/* Video picker + instant metadata check */}
          <label className="flex items-center justify-between gap-3 rounded-lg border border-dashed border-[#3b3b4c] hover:border-cyan-400/70 bg-[#14141a] px-4 py-3 cursor-pointer transition-colors">
            <div className="flex items-center gap-3 min-w-0">
              <Film className="w-5 h-5 text-cyan-400 shrink-0" />
              <div className="min-w-0">
                <p className="font-medium text-[#e4e4ee] truncate">
                  {probing
                    ? '正在解析视频时长与生成封面...'
                    : probed
                      ? `${probed.file.name} (${probed.width}×${probed.height} · ${probed.durationSec.toFixed(1)}s · ${(probed.file.size / (1024 * 1024)).toFixed(2)} MB)`
                      : '点击选择特效短片 (.mp4 / .webm / .mov)'}
                </p>
                <p className="text-[11px] text-[#7c7c8e]">
                  前端自动检测真实时长并截取封面，超过 {VFX_MAX_DURATION_SEC} 秒或 {Math.round(VFX_MAX_BYTES / (1024 * 1024))} MB 会自动拦截
                </p>
              </div>
            </div>
            <span className="px-2.5 py-1 rounded bg-[#232b3a] text-cyan-200 font-medium shrink-0">
              {probed ? '重新选择' : '选择视频'}
            </span>
            <input
              type="file"
              accept="video/mp4,video/webm,video/quicktime,.mp4,.webm,.mov,.m4v"
              onChange={(e) => void handleFilePick(e)}
              className="hidden"
            />
          </label>

          {probed && (
            <div className="rounded-lg overflow-hidden border border-[#2c2c38] bg-black aspect-video max-h-48 flex items-center justify-center">
              <video
                src={probed.previewUrl}
                muted
                loop
                autoPlay
                playsInline
                className="w-full h-full object-contain"
              />
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[11px] text-[#a0a0b4] mb-1">短片名称 *</label>
              <input
                type="text"
                required
                maxLength={100}
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="例如：黑底金色漫天星尘循环 10s"
                className="w-full rounded-md bg-[#121216] border border-[#343442] px-3 py-2 text-xs text-white focus:outline-none focus:border-cyan-400"
              />
            </div>
            <div>
              <label className="block text-[11px] text-[#a0a0b4] mb-1">分享者昵称（可选）</label>
              <input
                type="text"
                maxLength={60}
                value={author}
                onChange={(e) => setAuthor(e.target.value)}
                placeholder="例如：热心DD / Anonymous"
                className="w-full rounded-md bg-[#121216] border border-[#343442] px-3 py-2 text-xs text-white focus:outline-none focus:border-cyan-400"
              />
            </div>
          </div>

          {/* Blend Hint */}
          <div>
            <label className="block text-[11px] text-[#a0a0b4] mb-1.5">AE 推荐用法（方便新手直接套用）</label>
            <div className="grid grid-cols-2 gap-2">
              {(Object.keys(VFX_BLEND_META) as VfxBlendHint[]).map((k) => {
                const meta = VFX_BLEND_META[k];
                const active = blendHint === k;
                return (
                  <button
                    key={k}
                    type="button"
                    onClick={() => setBlendHint(k)}
                    className={`text-left rounded-lg border px-3 py-2 transition-colors cursor-pointer ${
                      active
                        ? 'bg-[#222a3d] border-cyan-400/70 text-white'
                        : 'bg-[#14141a] border-[#2b2b36] text-[#9898ac] hover:text-white'
                    }`}
                  >
                    <div className="font-medium text-[11px]">{meta.label}</div>
                  </button>
                );
              })}
            </div>
            <p className="text-[10px] text-[#84849a] mt-1">{VFX_BLEND_META[blendHint].aeTip}</p>
          </div>

          {/* Tags selector + manual input */}
          <div className="rounded-lg border border-[#2a2a36] bg-[#14141a] p-3 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 font-medium text-[#dce2f4]">
                <Tag className="w-3.5 h-3.5 text-cyan-400" />
                分类标签（手动输入或点选，{tags.length}/{VFX_MAX_TAGS}）*
              </span>
            </div>

            {tags.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {tags.map((t) => (
                  <span
                    key={t}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-cyan-500/20 border border-cyan-500/40 text-cyan-100 text-[11px]"
                  >
                    #{t}
                    <button
                      type="button"
                      onClick={() => setTags((prev) => prev.filter((x) => x !== t))}
                      className="hover:text-white cursor-pointer"
                    >
                      <X className="w-3 h-3" />
                    </button>
                  </span>
                ))}
              </div>
            )}

            <div className="flex gap-1.5">
              <input
                type="text"
                value={customTagInput}
                onChange={(e) => setCustomTagInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ',') {
                    e.preventDefault();
                    commitCustomTags();
                  }
                }}
                placeholder="手动输入自定义标签（回车或逗号添加，例如：星空、荧光棒、慢歌）"
                className="flex-1 rounded bg-[#0f0f14] border border-[#30303e] px-2.5 py-1.5 text-[11px] text-white focus:outline-none focus:border-cyan-400"
              />
              <button
                type="button"
                onClick={commitCustomTags}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-[#232b3a] hover:bg-[#2c374c] text-cyan-200 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                添加
              </button>
            </div>

            <div className="flex flex-wrap gap-1.5 pt-1">
              {VFX_PRESET_TAGS.map((preset) => {
                const selected = tags.includes(preset);
                return (
                  <button
                    key={preset}
                    type="button"
                    onClick={() => togglePresetTag(preset)}
                    className={`px-2 py-0.5 rounded-full text-[10px] border transition-colors cursor-pointer ${
                      selected
                        ? 'bg-cyan-500/25 border-cyan-400 text-cyan-100'
                        : 'bg-[#1a1a22] border-[#2d2d3a] text-[#9292a6] hover:text-white'
                    }`}
                  >
                    {selected ? '✓ ' : '+ '}
                    {preset}
                  </button>
                );
              })}
            </div>
          </div>

          <div>
            <label className="block text-[11px] text-[#a0a0b4] mb-1">适用场景 / 备注（可选）</label>
            <input
              type="text"
              maxLength={400}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="例如：适合抒情慢歌副歌叠在人物后面，Screen 50% 不透明度刚好"
              className="w-full rounded-md bg-[#121216] border border-[#343442] px-3 py-2 text-xs text-white focus:outline-none focus:border-cyan-400"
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
            <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-rose-300">
              {error}
            </div>
          )}

          <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#282832]">
            <button
              type="button"
              onClick={onClose}
              className="px-3.5 py-2 rounded-md border border-[#343440] text-[#b8b8c8] hover:text-white cursor-pointer"
            >
              取消
            </button>
            <button
              type="submit"
              disabled={submitting || probing || !probed}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-cyan-600 hover:bg-cyan-500 text-white font-medium disabled:opacity-50 cursor-pointer"
            >
              <Upload className="w-3.5 h-3.5" />
              {submitting ? '正在上传至 R2...' : '发布到特效短片库'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
