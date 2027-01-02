import React, { useEffect, useRef } from 'react';
import { FileText, Film, Image as ImageIcon, Music, RotateCcw, X } from 'lucide-react';
import type { VirtualAssetsInput } from '../../shared/types.ts';

const MEDIA_META_TIMEOUT_MS = 4000;

export type VirtualAssetsUpdater =
  | VirtualAssetsInput
  | ((prev: VirtualAssetsInput) => VirtualAssetsInput);

interface VirtualAssetsBarProps {
  assets: VirtualAssetsInput;
  canReset?: boolean;
  onChange: (next: VirtualAssetsUpdater, audioUrl?: string | null) => void;
  onReset: () => void;
}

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

    const cleanup = () => {
      audio.onloadedmetadata = null;
      audio.onerror = null;
      try {
        audio.removeAttribute('src');
        audio.load();
      } catch {
        // Ignore teardown errors
      }
    };

    const finish = (duration: number) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      cleanup();
      resolve({ objectUrl, duration });
    };

    const timer = setTimeout(() => finish(30), MEDIA_META_TIMEOUT_MS);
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

    const cleanup = () => {
      video.onloadedmetadata = null;
      video.onerror = null;
      try {
        video.removeAttribute('src');
        video.load();
      } catch {
        // Ignore teardown errors
      }
    };

    const finish = (width: number, height: number, duration: number) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      cleanup();
      resolve({ objectUrl, width, height, duration });
    };

    const timer = setTimeout(() => finish(1920, 1080, 6), MEDIA_META_TIMEOUT_MS);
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
  canReset,
  onChange,
  onReset,
}) => {
  const mountedRef = useRef(true);
  const coverSeqRef = useRef(0);
  const lrcSeqRef = useRef(0);
  const audioSeqRef = useRef(0);
  const videoSeqRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const hasCustom = Boolean(
    canReset || assets.coverDataUrl || assets.lrcText || assets.audioName || assets.videoUrl,
  );

  const handleCoverPick = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    const seq = ++coverSeqRef.current;
    try {
      const meta = await loadImageMeta(file);
      if (!mountedRef.current || seq !== coverSeqRef.current) return;
      onChange((prev) => ({
        ...prev,
        coverDataUrl: meta.dataUrl,
        coverName: file.name,
        coverWidth: meta.width,
        coverHeight: meta.height,
      }));
    } catch {
      // Ignore invalid/unreadable cover image
    }
  };

  const handleLrcPick = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    const seq = ++lrcSeqRef.current;
    try {
      const text = await file.text();
      if (!mountedRef.current || seq !== lrcSeqRef.current) return;
      onChange((prev) => ({
        ...prev,
        lrcText: text,
        lrcName: file.name,
      }));
    } catch {
      // Ignore unreadable lyrics file
    }
  };

  const handleAudioPick = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    const seq = ++audioSeqRef.current;
    const meta = await loadAudioMeta(file);
    if (!mountedRef.current || seq !== audioSeqRef.current) {
      try {
        URL.revokeObjectURL(meta.objectUrl);
      } catch {
        // Ignore revoke failure
      }
      return;
    }
    onChange(
      (prev) => ({
        ...prev,
        audioName: file.name,
        audioDuration: meta.duration,
      }),
      meta.objectUrl,
    );
  };

  const handleVideoPick = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    const seq = ++videoSeqRef.current;
    const meta = await loadVideoMeta(file);
    if (!mountedRef.current || seq !== videoSeqRef.current) {
      try {
        URL.revokeObjectURL(meta.objectUrl);
      } catch {
        // Ignore revoke failure
      }
      return;
    }
    onChange((prev) => ({
      ...prev,
      videoUrl: meta.objectUrl,
      videoName: file.name,
      videoWidth: meta.width,
      videoHeight: meta.height,
      videoDuration: meta.duration,
      videos: {
        ...(prev.videos ?? {}),
        [file.name]: {
          url: meta.objectUrl,
          name: file.name,
          width: meta.width,
          height: meta.height,
          duration: meta.duration,
        },
      },
    }));
  };

  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#2a2a35] bg-[#14141a] px-2.5 py-2 text-[11px]">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="text-[#808094] mr-0.5">本地虚拟素材槽：</span>

        <div
          className={`inline-flex items-center rounded border transition-colors ${
            assets.coverName
              ? 'bg-violet-500/15 border-violet-500/40 text-violet-200'
              : 'bg-[#1d1d26] hover:bg-[#262634] border-[#313140] text-[#c8c8d8]'
          }`}
        >
          <label
            className="inline-flex items-center gap-1 px-2 py-1 cursor-pointer"
            title="纯本地加载封面图，不上传服务器，立即在画布中替换封面层"
          >
            <ImageIcon className="w-3 h-3" />
            <span className="max-w-[110px] truncate">{assets.coverName || '替换封面图'}</span>
            <input
              type="file"
              accept="image/png,image/jpeg,image/webp,image/gif,image/bmp,image/avif"
              onChange={(e) => void handleCoverPick(e)}
              className="hidden"
            />
          </label>
          {assets.coverName && (
            <button
              type="button"
              onClick={() => {
                coverSeqRef.current++;
                onChange((prev) => ({
                  ...prev,
                  coverDataUrl: undefined,
                  coverName: undefined,
                  coverWidth: undefined,
                  coverHeight: undefined,
                }));
              }}
              className="pr-1.5 pl-0.5 py-1 text-violet-300/80 hover:text-white cursor-pointer"
              title="清除封面图"
              aria-label="清除封面图"
            >
              <X className="w-3 h-3" />
            </button>
          )}
        </div>

        <div
          className={`inline-flex items-center rounded border transition-colors ${
            assets.lrcName
              ? 'bg-sky-500/15 border-sky-500/40 text-sky-200'
              : 'bg-[#1d1d26] hover:bg-[#262634] border-[#313140] text-[#c8c8d8]'
          }`}
        >
          <label
            className="inline-flex items-center gap-1 px-2 py-1 cursor-pointer"
            title="纯本地载入 .lrc / .srt 歌词，立即在画布中同步滚动"
          >
            <FileText className="w-3 h-3" />
            <span className="max-w-[110px] truncate">{assets.lrcName || '替换歌词 .lrc'}</span>
            <input type="file" accept=".lrc,.srt,.txt" onChange={(e) => void handleLrcPick(e)} className="hidden" />
          </label>
          {assets.lrcName && (
            <button
              type="button"
              onClick={() => {
                lrcSeqRef.current++;
                onChange((prev) => ({
                  ...prev,
                  lrcText: undefined,
                  lrcName: undefined,
                }));
              }}
              className="pr-1.5 pl-0.5 py-1 text-sky-300/80 hover:text-white cursor-pointer"
              title="清除歌词"
              aria-label="清除歌词"
            >
              <X className="w-3 h-3" />
            </button>
          )}
        </div>

        <div
          className={`inline-flex items-center rounded border transition-colors ${
            assets.audioName
              ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-200'
              : 'bg-[#1d1d26] hover:bg-[#262634] border-[#313140] text-[#c8c8d8]'
          }`}
        >
          <label
            className="inline-flex items-center gap-1 px-2 py-1 cursor-pointer"
            title="纯本地载入音频，自动同步真实时长并支持网页内声画同步试听"
          >
            <Music className="w-3 h-3" />
            <span className="max-w-[110px] truncate">{assets.audioName || '载入试听音频'}</span>
            <input type="file" accept="audio/*" onChange={(e) => void handleAudioPick(e)} className="hidden" />
          </label>
          {assets.audioName && (
            <button
              type="button"
              onClick={() => {
                audioSeqRef.current++;
                onChange(
                  (prev) => ({
                    ...prev,
                    audioName: undefined,
                    audioDuration: undefined,
                  }),
                  null,
                );
              }}
              className="pr-1.5 pl-0.5 py-1 text-emerald-300/80 hover:text-white cursor-pointer"
              title="清除试听音频"
              aria-label="清除试听音频"
            >
              <X className="w-3 h-3" />
            </button>
          )}
        </div>

        <div
          className={`inline-flex items-center rounded border transition-colors ${
            assets.videoName
              ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-200'
              : 'bg-[#1d1d26] hover:bg-[#262634] border-[#313140] text-[#c8c8d8]'
          }`}
        >
          <label
            className="inline-flex items-center gap-1 px-2 py-1 cursor-pointer"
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
          {assets.videoName && (
            <button
              type="button"
              onClick={() => {
                videoSeqRef.current++;
                onChange((prev) => ({
                  ...prev,
                  videoUrl: undefined,
                  videoName: undefined,
                  videoWidth: undefined,
                  videoHeight: undefined,
                  videoDuration: undefined,
                  videos: undefined,
                }));
              }}
              className="pr-1.5 pl-0.5 py-1 text-cyan-300/80 hover:text-white cursor-pointer"
              title="清除特效短片"
              aria-label="清除特效短片"
            >
              <X className="w-3 h-3" />
            </button>
          )}
        </div>
      </div>

      {hasCustom && (
        <button
          type="button"
          onClick={() => {
            coverSeqRef.current++;
            lrcSeqRef.current++;
            audioSeqRef.current++;
            videoSeqRef.current++;
            onReset();
          }}
          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#23232d] hover:bg-[#2e2e3c] text-[#a6a6bc] hover:text-white cursor-pointer"
        >
          <RotateCcw className="w-3 h-3" />
          恢复默认
        </button>
      )}
    </div>
  );
};
