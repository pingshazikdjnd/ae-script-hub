import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Camera,
  Pause,
  Play,
  RotateCcw,
  Square,
  Video,
  Volume2,
  VolumeX,
} from 'lucide-react';
import type { CompIR } from '../../shared/types.ts';
import {
  computeAudioSyncedCompTime,
  detectSpectrumLayers,
  formatTimecode,
  pauseCachedVideos,
  releaseMediaCache,
  renderCompFrame,
} from '../renderer/comp-renderer.ts';
import { useCanvasMedia } from '../hooks/useCanvasMedia.ts';
import { LayerInspector } from './LayerInspector.tsx';

interface CompViewportProps {
  comps: CompIR[];
  activeCompId: string | null;
  audioObjectUrl?: string | null;
  compact?: boolean;
}

export const CompViewport: React.FC<CompViewportProps> = ({
  comps,
  activeCompId,
  audioObjectUrl,
  compact = false,
}) => {
  const [selectedCompId, setSelectedCompId] = useState<string | null>(activeCompId);
  const [isPlaying, setIsPlaying] = useState(true);
  const [muted, setMuted] = useState(false);
  const [currentTime, setCurrentTime] = useState(0);
  const [imgRevision, setImgRevision] = useState(0);
  const [hiddenLayerIds, setHiddenLayerIds] = useState<Set<string>>(() => new Set());
  const [soloLayerId, setSoloLayerId] = useState<string | null>(null);
  const [selectedLayerId, setSelectedLayerId] = useState<string | null>(null);

  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const audioRef = useRef<HTMLAudioElement | null>(null);

  useEffect(() => {
    pauseCachedVideos();
    setSelectedCompId(activeCompId);
    setCurrentTime(0);
    setIsPlaying(true);
    setHiddenLayerIds(new Set());
    setSoloLayerId(null);
    setSelectedLayerId(null);
    if (audioRef.current) audioRef.current.currentTime = 0;
    return () => {
      pauseCachedVideos();
    };
  }, [activeCompId, comps]);

  useEffect(() => {
    return () => {
      releaseMediaCache();
    };
  }, []);

  const comp = useMemo(() => {
    return comps.find((c) => c.id === selectedCompId) ?? comps[0] ?? null;
  }, [comps, selectedCompId]);

  const spectrumLayerMap = useMemo(() => detectSpectrumLayers(comp), [comp]);

  useEffect(() => {
    return () => {
      pauseCachedVideos();
    };
  }, [comp?.id]);

  const restartForRecord = useCallback(() => {
    setCurrentTime(0);
    if (audioRef.current) audioRef.current.currentTime = 0;
    setIsPlaying(true);
  }, []);

  const {
    liveFftActive,
    recordingSecLeft,
    exportNote,
    ensureWebAudioGraph,
    readLiveFreqBins,
    exportPng,
    toggleRecordWebm,
  } = useCanvasMedia({
    comp,
    canvasRef,
    audioRef,
    audioObjectUrl,
    isPlaying,
    muted,
    currentTime,
    onRestartForRecord: restartForRecord,
  });

  useEffect(() => {
    if (!comp || !isPlaying) return;
    let rafId = 0;
    let lastTs = performance.now();

    const tick = (now: number) => {
      const dt = Math.min(0.1, Math.max(0, (now - lastTs) / 1000));
      lastTs = now;
      setCurrentTime((prev) => {
        const audioEl = audioRef.current;
        if (audioEl && audioObjectUrl && !audioEl.paused && Number.isFinite(audioEl.currentTime)) {
          return computeAudioSyncedCompTime(audioEl.currentTime, comp.duration);
        }
        const next = prev + dt;
        return next >= comp.duration ? 0 : next;
      });
      rafId = requestAnimationFrame(tick);
    };

    rafId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafId);
  }, [comp, isPlaying, audioObjectUrl]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas || !comp) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    if (canvas.width !== comp.width) canvas.width = comp.width;
    if (canvas.height !== comp.height) canvas.height = comp.height;

    const { bins, sampleRate } = readLiveFreqBins();
    renderCompFrame(
      ctx,
      comp,
      currentTime,
      {
        duration: comp.duration,
        width: comp.width,
        height: comp.height,
        frameDuration: 1 / (comp.frameRate || 30),
        freqBins: bins,
        sampleRate,
      },
      spectrumLayerMap,
      () => setImgRevision((r) => r + 1),
      {
        hiddenLayerIds,
        soloLayerId,
        highlightedLayerId: selectedLayerId,
        isPlaying,
      },
    );
  }, [
    comp,
    currentTime,
    imgRevision,
    spectrumLayerMap,
    readLiveFreqBins,
    hiddenLayerIds,
    soloLayerId,
    selectedLayerId,
    isPlaying,
  ]);

  const handleToggleHidden = useCallback((layerId: string) => {
    setHiddenLayerIds((prev) => {
      const next = new Set(prev);
      if (next.has(layerId)) next.delete(layerId);
      else next.add(layerId);
      return next;
    });
  }, []);

  const handleToggleSolo = useCallback((layerId: string) => {
    setSoloLayerId((prev) => (prev === layerId ? null : layerId));
  }, []);

  const handleSeek = useCallback((t: number) => {
    setIsPlaying(false);
    setCurrentTime(t);
    if (audioRef.current) {
      audioRef.current.currentTime = t;
      audioRef.current.pause();
    }
  }, []);

  if (!comp) {
    return (
      <div className="h-full min-h-[260px] flex flex-col items-center justify-center text-center p-6 text-xs text-[#7c7c8c] border border-dashed border-[#2e2e38] rounded-lg bg-[#141418]">
        <p className="font-medium text-[#a4a4b4] mb-1">暂无合成画布输出</p>
        <p>当脚本调用 <code className="text-[#8ab0ff]">app.project.items.addComp(...)</code> 创建图层/关键帧，或点击左侧模拟面板中的按钮时，将在此处实时渲染动画预览。</p>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-3 h-full">
      {/* Header bar */}
      <div className="flex items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-2 min-w-0">
          {comps.length > 1 ? (
            <select
              value={comp.id}
              onChange={(e) => {
                setSelectedCompId(e.target.value);
                setCurrentTime(0);
              }}
              className="rounded bg-[#1e1e24] border border-[#34343f] px-2 py-1 text-xs text-[#e2e2e8]"
            >
              {comps.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name}
                </option>
              ))}
            </select>
          ) : (
            <span className="font-medium text-[#e2e2e8] truncate">{comp.name}</span>
          )}
          <span className="px-1.5 py-0.5 rounded bg-[#23232b] text-[10px] font-mono text-[#9090a4]">
            {comp.width}×{comp.height} · {comp.frameRate}fps
          </span>
          {liveFftActive && spectrumLayerMap.size > 0 && (
            <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/35 text-[10px] font-mono text-emerald-300 animate-pulse">
              <Activity className="w-3 h-3" />
              LIVE FFT ({spectrumLayerMap.size})
            </span>
          )}
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {exportNote && <span className="text-[10px] text-emerald-300">{exportNote}</span>}
          <span className="font-mono text-[11px] text-[#6b95ff]">
            {formatTimecode(currentTime, comp.frameRate)} / {comp.duration.toFixed(1)}s
          </span>
        </div>
      </div>

      {/* Canvas Viewport */}
      <div className="relative w-full aspect-video rounded-lg overflow-hidden border border-[#30303b] bg-[#0d0d11] shadow-inner flex items-center justify-center">
        <canvas ref={canvasRef} className="w-full h-full object-contain block" />
      </div>

      {/* Playback & Export Controls */}
      <div className="flex flex-wrap items-center gap-2 rounded-lg bg-[#1c1c22] border border-[#2d2d37] px-3 py-2">
        {audioObjectUrl && <audio ref={audioRef} src={audioObjectUrl} loop className="hidden" />}
        <button
          type="button"
          onClick={() => {
            if (!isPlaying) ensureWebAudioGraph();
            setIsPlaying((p) => !p);
          }}
          className="p-1.5 rounded bg-[#2b3042] hover:bg-[#3c4560] text-[#e5ebff] transition-colors cursor-pointer"
          title={isPlaying ? '暂停' : '播放'}
        >
          {isPlaying ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
        </button>
        <button
          type="button"
          onClick={() => {
            ensureWebAudioGraph();
            restartForRecord();
          }}
          className="p-1.5 rounded bg-[#24242c] hover:bg-[#31313d] text-[#c2c2d0] transition-colors cursor-pointer"
          title="重播"
        >
          <RotateCcw className="w-3.5 h-3.5" />
        </button>
        {audioObjectUrl && (
          <button
            type="button"
            onClick={() => setMuted((m) => !m)}
            className="p-1.5 rounded bg-[#24242c] hover:bg-[#31313d] text-[#c2c2d0] transition-colors cursor-pointer"
            title={muted ? '取消静音' : '静音'}
          >
            {muted ? <VolumeX className="w-3.5 h-3.5 text-rose-300" /> : <Volume2 className="w-3.5 h-3.5 text-emerald-300" />}
          </button>
        )}
        <input
          type="range"
          min={0}
          max={comp.duration}
          step={1 / comp.frameRate}
          value={currentTime}
          onChange={(e) => {
            const t = Number(e.target.value);
            setIsPlaying(false);
            setCurrentTime(t);
            if (audioRef.current) {
              audioRef.current.currentTime = t;
              audioRef.current.pause();
            }
          }}
          className="flex-1 min-w-[100px] accent-[#4f7cff] cursor-pointer"
        />

        <div className="flex items-center gap-1.5 pl-1 border-l border-[#2e2e3a]">
          <button
            type="button"
            onClick={exportPng}
            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#24242d] hover:bg-[#323240] text-[11px] text-[#c8c8d8] transition-colors cursor-pointer"
            title="导出当前帧高清 PNG 截图"
          >
            <Camera className="w-3.5 h-3.5 text-[#8db2ff]" />
            <span className="hidden sm:inline">截图</span>
          </button>
          <button
            type="button"
            onClick={toggleRecordWebm}
            className={`inline-flex items-center gap-1 px-2 py-1 rounded text-[11px] transition-colors cursor-pointer ${
              recordingSecLeft !== null
                ? 'bg-rose-500/25 border border-rose-500/50 text-rose-200 animate-pulse'
                : 'bg-[#24242d] hover:bg-[#323240] text-[#c8c8d8]'
            }`}
            title={recordingSecLeft !== null ? '点击立即停止并导出 WebM' : '录制 5 秒动效预览视频 (.webm)'}
          >
            {recordingSecLeft !== null ? (
              <>
                <Square className="w-3 h-3 fill-current" />
                <span>录制 {recordingSecLeft.toFixed(1)}s</span>
              </>
            ) : (
              <>
                <Video className="w-3.5 h-3.5 text-emerald-400" />
                <span className="hidden sm:inline">录屏5s</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* Interactive Layer Inspector & Mini Timeline */}
      {!compact && (
        <LayerInspector
          comp={comp}
          currentTime={currentTime}
          hiddenLayerIds={hiddenLayerIds}
          soloLayerId={soloLayerId}
          selectedLayerId={selectedLayerId}
          onToggleHidden={handleToggleHidden}
          onToggleSolo={handleToggleSolo}
          onSelectLayer={setSelectedLayerId}
          onResetVisibility={() => {
            setHiddenLayerIds(new Set());
            setSoloLayerId(null);
          }}
          onSeek={handleSeek}
        />
      )}
    </div>
  );
};
