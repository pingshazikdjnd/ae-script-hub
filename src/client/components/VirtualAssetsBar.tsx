import React from 'react';
import { FileText, Film, Image as ImageIcon, Music, RotateCcw } from 'lucide-react';
import type { VirtualAssetsInput } from '../../shared/types.ts';

interface VirtualAssetsBarProps {
  assets: VirtualAssetsInput;
  hasCustom?: boolean;
  onChange: (patch: Partial<VirtualAssetsInput>, audioUrl?: string | null) => void;
  onReset: () => void;
}

const LOCAL_MEDIA_PROBE_TIMEOUT_MS = 5000;

function loadImageMeta(file: File): Promise<{ dataUrl: string; width: number; height: number }> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const dataUrl = String(reader.result || '');
      const img = new Image();
      img.onload = () => resolve({ dataUrl, width: img.naturalWidth || 720, height: img.naturalHeight || 720 });
      img.onerror = () => resolve({ dataUrl, width: 720, height: 720 });
      img.src = dataUrl;
    };
    reader.onerror = () => reject(new Error('读取封面图失败'));
    reader.readAsDataURL(file);
  });
}

function loadAudioMeta(file: File): Promise<{ objectUrl: string; duration: number }> {
  return new Promise((resolve) => {
    const objectUrl = URL.createObjectURL(file);
    const audio = new Audio();
    audio.preload = 'metadata';
    let settled = false;
    const finish = (duration: number) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      audio.onloadedmetadata = null;
      audio.onerror = null;
      try {
        audio.pause();
      } catch {
        // ignore
      }
      audio.removeAttribute('src');
      try {
        audio.load();
      } catch {
        // ignore
      }
      resolve({ objectUrl, duration });
    };
    const timer = setTimeout(() => finish(30), LOCAL_MEDIA_PROBE_TIMEOUT_MS);
    audio.onloadedmetadata = () => {
      finish(Number.isFinite(audio.duration) && audio.duration > 0 ? audio.duration : 30);
    };
    audio.onerror = () => finish(30);
    audio.src = objectUrl;
  });
}

function loadVideoMeta(
  file: File,
): Promise<{ objectUrl: string; width: number; height: number; duration: number }> {
  return new Promise((resolve) => {
    const objectUrl = URL.createObjectURL(file);
    const video = document.createElement('video');
    video.preload = 'metadata';
    video.muted = true;
    let settled = false;
    const finish = (width: number, height: number, duration: number) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      video.onloadedmetadata = null;
      video.onerror = null;
      try {
        video.pause();
      } catch {
        // ignore
      }
      video.removeAttribute('src');
      try {
        video.load();
      } catch {
        // ignore
      }
      resolve({ objectUrl, width, height, duration });
    };
    const timer = setTimeout(() => finish(1920, 1080, 6), LOCAL_MEDIA_PROBE_TIMEOUT_MS);
    video.onloadedmetadata = () => {
      finish(
        video.videoWidth || 1920,
        video.videoHeight || 1080,
        Number.isFinite(video.duration) && video.duration > 0 ? video.duration : 6,
      );
    };
    video.onerror = () => finish(1920, 1080, 6);
    video.src = objectUrl;
  });
}

export const VirtualAssetsBar: React.FC<VirtualAssetsBarProps> = ({
  assets,
  hasCustom,
  onChange,
  onReset,
}) => {
  const showReset =
    hasCustom ?? Boolean(assets.coverDataUrl || assets.lrcText || assets.audioName || assets.videoUrl);

  const handleCoverPick = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    const meta = await loadImageMeta(file);
    onChange({
      coverDataUrl: meta.dataUrl,
      coverName: file.name,
      coverWidth: meta.width,
      coverHeight: meta.height,
    });
  };

  const handleLrcPick = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    const text = await file.text();
    onChange({
      lrcText: text,
      lrcName: file.name,
    });
  };

  const handleAudioPick = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    const meta = await loadAudioMeta(file);
    onChange(
      {
        audioName: file.name,
        audioDuration: meta.duration,
      },
      meta.objectUrl,
    );
  };

  const handleVideoPick = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    const meta = await loadVideoMeta(file);
    onChange({
      videoUrl: meta.objectUrl,
      videoName: file.name,
      videoWidth: meta.width,
      videoHeight: meta.height,
      videoDuration: meta.duration,
      videos: {
        [file.name]: {
          url: meta.objectUrl,
          name: file.name,
          width: meta.width,
          height: meta.height,
          duration: meta.duration,
        },
      },
    });
  };

  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#2a2a35] bg-[#14141a] px-2.5 py-2 text-[11px]">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="text-[#808094] mr-0.5">本地虚拟素材槽：</span>

        <label
          className={`inline-flex items-center gap-1 px-2 py-1 rounded border cursor-pointer transition-colors ${
            assets.coverName
              ? 'bg-violet-500/15 border-violet-500/40 text-violet-200'
              : 'bg-[#1d1d26] hover:bg-[#262634] border-[#313140] text-[#c8c8d8]'
          }`}
          title="纯本地加载封面图，不上传服务器，立即在画布中替换封面层"
        >
          <ImageIcon className="w-3 h-3" />
          <span className="max-w-[110px] truncate">{assets.coverName || '替换封面图'}</span>
          <input type="file" accept="image/*" onChange={(e) => void handleCoverPick(e)} className="hidden" />
        </label>

        <label
          className={`inline-flex items-center gap-1 px-2 py-1 rounded border cursor-pointer transition-colors ${
            assets.lrcName
              ? 'bg-sky-500/15 border-sky-500/40 text-sky-200'
              : 'bg-[#1d1d26] hover:bg-[#262634] border-[#313140] text-[#c8c8d8]'
          }`}
          title="纯本地载入 .lrc / .srt 歌词，立即在画布中同步滚动"
        >
          <FileText className="w-3 h-3" />
          <span className="max-w-[110px] truncate">{assets.lrcName || '替换歌词 .lrc'}</span>
          <input type="file" accept=".lrc,.srt,.txt" onChange={(e) => void handleLrcPick(e)} className="hidden" />
        </label>

        <label
          className={`inline-flex items-center gap-1 px-2 py-1 rounded border cursor-pointer transition-colors ${
            assets.audioName
              ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-200'
              : 'bg-[#1d1d26] hover:bg-[#262634] border-[#313140] text-[#c8c8d8]'
          }`}
          title="纯本地载入音频，自动同步真实时长并支持网页内声画同步试听"
        >
          <Music className="w-3 h-3" />
          <span className="max-w-[110px] truncate">{assets.audioName || '载入试听音频'}</span>
          <input type="file" accept="audio/*" onChange={(e) => void handleAudioPick(e)} className="hidden" />
        </label>

        <label
          className={`inline-flex items-center gap-1 px-2 py-1 rounded border cursor-pointer transition-colors ${
            assets.videoName
              ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-200'
              : 'bg-[#1d1d26] hover:bg-[#262634] border-[#313140] text-[#c8c8d8]'
          }`}
          title="纯本地载入特效短片 (.mp4/.webm/.mov)，支持黑底 Screen/Add 叠加与 Luma 遮罩逐帧同步"
        >
          <Film className="w-3 h-3" />
          <span className="max-w-[110px] truncate">{assets.videoName || '载入特效短片'}</span>
          <input
            type="file"
            accept="video/mp4,video/webm,video/quicktime,.mp4,.webm,.mov,.m4v"
            onChange={(e) => void handleVideoPick(e)}
            className="hidden"
          />
        </label>
      </div>

      {showReset && (
        <button
          type="button"
          onClick={onReset}
          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#23232d] hover:bg-[#2e2e3c] text-[#a6a6bc] hover:text-white cursor-pointer"
        >
          <RotateCcw className="w-3 h-3" />
          恢复默认
        </button>
      )}
    </div>
  );
};
