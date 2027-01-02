import { useCallback, useEffect, useRef, useState } from 'react';
import type { CompIR } from '../../shared/types.ts';
import { formatTimecode } from '../renderer/comp-renderer.ts';

const RECORD_MAX_SEC = 5;

interface BoundAudioGraph {
  ctx: AudioContext;
  source: MediaElementAudioSourceNode;
  analyser: AnalyserNode;
  streamDest: MediaStreamAudioDestinationNode;
  freqBins: Uint8Array<ArrayBuffer>;
}

// Retain Web Audio graph per <audio> element so React <StrictMode> double-mount
// never leaves an element permanently bound to a closed AudioContext.
const mediaElementAudioGraphs = new WeakMap<HTMLAudioElement, BoundAudioGraph>();

function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

interface UseCanvasMediaOptions {
  comp: CompIR | null;
  canvasRef: React.RefObject<HTMLCanvasElement | null>;
  audioRef: React.RefObject<HTMLAudioElement | null>;
  audioObjectUrl?: string | null;
  isPlaying: boolean;
  muted: boolean;
  currentTime: number;
  onRestartForRecord: () => void;
}

export function useCanvasMedia({
  comp,
  canvasRef,
  audioRef,
  audioObjectUrl,
  isPlaying,
  muted,
  currentTime,
  onRestartForRecord,
}: UseCanvasMediaOptions) {
  const [liveFftActive, setLiveFftActive] = useState(false);
  const [recordingSecLeft, setRecordingSecLeft] = useState<number | null>(null);
  const [exportNote, setExportNote] = useState<string | null>(null);

  const audioCtxRef = useRef<AudioContext | null>(null);
  const analyserRef = useRef<AnalyserNode | null>(null);
  const audioSourceConnectedRef = useRef<HTMLAudioElement | null>(null);
  const audioDestRef = useRef<MediaStreamAudioDestinationNode | null>(null);
  const freqBinsRef = useRef<Uint8Array<ArrayBuffer> | null>(null);

  const recorderRef = useRef<MediaRecorder | null>(null);
  const recordTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const recordStreamRef = useRef<MediaStream | null>(null);
  const exportNoteTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const showExportNote = useCallback((note: string, durationMs = 2500) => {
    if (exportNoteTimerRef.current) {
      clearTimeout(exportNoteTimerRef.current);
      exportNoteTimerRef.current = null;
    }
    setExportNote(note);
    exportNoteTimerRef.current = setTimeout(() => {
      exportNoteTimerRef.current = null;
      setExportNote(null);
    }, durationMs);
  }, []);

  const ensureWebAudioGraph = useCallback(() => {
    const el = audioRef.current;
    if (!el || !audioObjectUrl) return;
    const existing = mediaElementAudioGraphs.get(el);
    if (existing && existing.ctx.state !== 'closed') {
      audioCtxRef.current = existing.ctx;
      analyserRef.current = existing.analyser;
      audioDestRef.current = existing.streamDest;
      freqBinsRef.current = existing.freqBins;
      audioSourceConnectedRef.current = el;
      if (existing.ctx.state === 'suspended') {
        void existing.ctx.resume().catch(() => {});
      }
      return;
    }
    if (audioSourceConnectedRef.current === el) {
      if (audioCtxRef.current?.state === 'suspended') {
        void audioCtxRef.current.resume().catch(() => {});
      }
      return;
    }
    try {
      const AudioCtx =
        window.AudioContext ||
        (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = audioCtxRef.current && audioCtxRef.current.state !== 'closed' ? audioCtxRef.current : new AudioCtx();
      audioCtxRef.current = ctx;

      const source = ctx.createMediaElementSource(el);
      const analyser = ctx.createAnalyser();
      analyser.fftSize = 512;
      analyser.smoothingTimeConstant = 0.78;

      const streamDest = ctx.createMediaStreamDestination();
      source.connect(analyser);
      analyser.connect(ctx.destination);
      analyser.connect(streamDest);

      const freqBins = new Uint8Array(new ArrayBuffer(analyser.frequencyBinCount));
      mediaElementAudioGraphs.set(el, { ctx, source, analyser, streamDest, freqBins });
      analyserRef.current = analyser;
      audioDestRef.current = streamDest;
      freqBinsRef.current = freqBins;
      audioSourceConnectedRef.current = el;
    } catch {
      // Ignore if browser restricts Web Audio in current context
    }
  }, [audioObjectUrl, audioRef]);

  useEffect(() => {
    return () => {
      if (recordTimerRef.current) {
        clearInterval(recordTimerRef.current);
        recordTimerRef.current = null;
      }
      if (exportNoteTimerRef.current) {
        clearTimeout(exportNoteTimerRef.current);
        exportNoteTimerRef.current = null;
      }
      if (recorderRef.current) {
        const rec = recorderRef.current;
        rec.ondataavailable = null;
        rec.onstop = null;
        if (rec.state !== 'inactive') {
          try {
            rec.stop();
          } catch {
            // Ignore recorder stop errors during unmount
          }
        }
        recorderRef.current = null;
      }
      if (recordStreamRef.current) {
        recordStreamRef.current.getTracks().forEach((t) => {
          try {
            t.stop();
          } catch {
            // Ignore track stop errors
          }
        });
        recordStreamRef.current = null;
      }
      if (audioCtxRef.current && audioCtxRef.current.state !== 'closed') {
        void audioCtxRef.current.suspend?.().catch(() => {});
      }
    };
  }, []);

  useEffect(() => {
    const el = audioRef.current;
    if (!el || !audioObjectUrl) {
      setLiveFftActive(false);
      return;
    }
    let cancelled = false;
    el.muted = muted;
    if (isPlaying) {
      ensureWebAudioGraph();
      if (Math.abs(el.currentTime - currentTime) > 0.35) {
        el.currentTime = currentTime;
      }
      el.play()
        .then(() => {
          if (!cancelled) setLiveFftActive(true);
        })
        .catch(() => {
          if (!cancelled) setLiveFftActive(false);
        });
    } else {
      el.pause();
      setLiveFftActive(false);
    }
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isPlaying, muted, audioObjectUrl, ensureWebAudioGraph]);

  const readLiveFreqBins = useCallback((): { bins: Uint8Array | null; sampleRate: number } => {
    const audioEl = audioRef.current;
    const sampleRate = audioCtxRef.current?.sampleRate || 44100;
    if (audioObjectUrl && audioEl && !audioEl.paused && analyserRef.current && freqBinsRef.current) {
      analyserRef.current.getByteFrequencyData(freqBinsRef.current);
      let energySum = 0;
      for (let i = 0; i < freqBinsRef.current.length; i += 4) energySum += freqBinsRef.current[i];
      if (energySum > 0) {
        return { bins: freqBinsRef.current, sampleRate };
      }
    }
    return { bins: null, sampleRate };
  }, [audioObjectUrl, audioRef]);

  const exportPng = useCallback(() => {
    const canvas = canvasRef.current;
    if (!canvas || !comp) return;
    canvas.toBlob((blob) => {
      if (!blob) return;
      const safe = comp.name.replace(/[^a-zA-Z0-9._\-\u4e00-\u9fa5]/g, '_');
      triggerBlobDownload(
        blob,
        `${safe}_${formatTimecode(currentTime, comp.frameRate).replace(/:/g, '-')}.png`,
      );
      showExportNote('已导出高清 PNG 帧', 2200);
    }, 'image/png');
  }, [canvasRef, comp, currentTime, showExportNote]);

  const stopRecording = useCallback(() => {
    if (recordTimerRef.current) {
      clearInterval(recordTimerRef.current);
      recordTimerRef.current = null;
    }
    if (recorderRef.current && recorderRef.current.state !== 'inactive') {
      recorderRef.current.stop();
    }
    setRecordingSecLeft(null);
  }, []);

  const toggleRecordWebm = useCallback(() => {
    if (recordingSecLeft !== null || (recorderRef.current && recorderRef.current.state !== 'inactive')) {
      stopRecording();
      return;
    }
    const canvas = canvasRef.current;
    if (!canvas || !comp || typeof MediaRecorder === 'undefined' || !canvas.captureStream) {
      showExportNote('当前浏览器不支持 Canvas MediaRecorder 录屏', 3000);
      return;
    }

    let videoStream: MediaStream | null = null;
    try {
      videoStream = canvas.captureStream(30);
      recordStreamRef.current = videoStream;
      const tracks: MediaStreamTrack[] = [...videoStream.getVideoTracks()];
      if (audioObjectUrl && !muted) {
        ensureWebAudioGraph();
        if (audioDestRef.current) {
          tracks.push(...audioDestRef.current.stream.getAudioTracks());
        }
      }
      const combined = new MediaStream(tracks);

      const candidates = ['video/webm;codecs=vp9,opus', 'video/webm;codecs=vp8,opus', 'video/webm'];
      const mimeType = candidates.find((m) => MediaRecorder.isTypeSupported(m)) || '';
      const recorder = new MediaRecorder(combined, mimeType ? { mimeType } : undefined);
      const chunks: BlobPart[] = [];

      recorder.ondataavailable = (ev) => {
        if (ev.data && ev.data.size > 0) chunks.push(ev.data);
      };
      recorder.onstop = () => {
        videoStream?.getTracks().forEach((t) => {
          try {
            t.stop();
          } catch {
            // Ignore track stop errors
          }
        });
        if (recordStreamRef.current === videoStream) {
          recordStreamRef.current = null;
        }
        const blob = new Blob(chunks, { type: mimeType || 'video/webm' });
        if (blob.size > 0) {
          const safe = comp.name.replace(/[^a-zA-Z0-9._\-\u4e00-\u9fa5]/g, '_');
          triggerBlobDownload(blob, `${safe}_preview.webm`);
          showExportNote('已导出 WebM 预览视频', 2500);
        }
        if (recorderRef.current === recorder) {
          recorderRef.current = null;
        }
      };

      onRestartForRecord();
      recorder.start(200);
      recorderRef.current = recorder;

      const startedAt = Date.now();
      setRecordingSecLeft(RECORD_MAX_SEC);
      recordTimerRef.current = setInterval(() => {
        const elapsed = (Date.now() - startedAt) / 1000;
        const left = Math.max(0, RECORD_MAX_SEC - elapsed);
        if (left <= 0.05) {
          stopRecording();
        } else {
          setRecordingSecLeft(Number(left.toFixed(1)));
        }
      }, 150);
    } catch {
      videoStream?.getTracks().forEach((t) => {
        try {
          t.stop();
        } catch {
          // Ignore track stop errors
        }
      });
      if (recordStreamRef.current === videoStream) {
        recordStreamRef.current = null;
      }
      showExportNote('启动录屏失败，请重试', 2500);
    }
  }, [
    recordingSecLeft,
    stopRecording,
    canvasRef,
    comp,
    audioObjectUrl,
    muted,
    ensureWebAudioGraph,
    onRestartForRecord,
    showExportNote,
  ]);

  return {
    liveFftActive,
    recordingSecLeft,
    exportNote,
    ensureWebAudioGraph,
    readLiveFreqBins,
    exportPng,
    toggleRecordWebm,
  };
}
