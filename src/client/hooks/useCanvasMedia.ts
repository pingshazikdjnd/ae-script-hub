import { useCallback, useEffect, useRef, useState } from 'react';
import type { CompIR } from '../../shared/types.ts';
import { formatTimecode } from '../renderer/comp-renderer.ts';

const RECORD_MAX_SEC = 5;
const stoppedCaptureStreams = new WeakSet<MediaStream>();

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
  const audioSourceNodeRef = useRef<MediaElementAudioSourceNode | null>(null);
  const analyserRef = useRef<AnalyserNode | null>(null);
  const audioSourceConnectedRef = useRef<HTMLAudioElement | null>(null);
  const audioDestRef = useRef<MediaStreamAudioDestinationNode | null>(null);
  const freqBinsRef = useRef<Uint8Array<ArrayBuffer> | null>(null);

  const recorderRef = useRef<MediaRecorder | null>(null);
  const captureStreamRef = useRef<MediaStream | null>(null);
  const recordTimerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const exportNoteTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const unmountedRef = useRef(false);

  const showExportNote = useCallback((note: string, durationMs: number) => {
    if (unmountedRef.current) return;
    if (exportNoteTimerRef.current) {
      clearTimeout(exportNoteTimerRef.current);
      exportNoteTimerRef.current = null;
    }
    setExportNote(note);
    exportNoteTimerRef.current = setTimeout(() => {
      exportNoteTimerRef.current = null;
      if (!unmountedRef.current) {
        setExportNote(null);
      }
    }, durationMs);
  }, []);

  const stopCaptureStream = useCallback((expectedStream?: MediaStream | null) => {
    const stream = expectedStream !== undefined ? expectedStream : captureStreamRef.current;
    if (!stream) return;
    if (captureStreamRef.current === stream) {
      captureStreamRef.current = null;
    }
    if (stoppedCaptureStreams.has(stream)) return;
    stoppedCaptureStreams.add(stream);
    try {
      for (const track of stream.getTracks()) {
        track.stop();
      }
    } catch {
      // Ignore track stop errors
    }
  }, []);

  const disconnectWebAudioNodes = useCallback(() => {
    try {
      audioSourceNodeRef.current?.disconnect();
    } catch {
      // Ignore disconnect errors
    }
    try {
      analyserRef.current?.disconnect();
    } catch {
      // Ignore disconnect errors
    }
    try {
      audioDestRef.current?.disconnect();
    } catch {
      // Ignore disconnect errors
    }
    audioSourceNodeRef.current = null;
    analyserRef.current = null;
    audioDestRef.current = null;
    freqBinsRef.current = null;
    audioSourceConnectedRef.current = null;
  }, []);

  const ensureWebAudioGraph = useCallback(() => {
    const el = audioRef.current;
    if (!el || !audioObjectUrl) return;
    if (
      audioSourceConnectedRef.current === el &&
      audioCtxRef.current &&
      audioCtxRef.current.state !== 'closed'
    ) {
      if (audioCtxRef.current.state === 'suspended') {
        void audioCtxRef.current.resume().catch(() => {});
      }
      return;
    }
    disconnectWebAudioNodes();
    if (audioCtxRef.current?.state === 'closed') {
      audioCtxRef.current = null;
    }
    try {
      const AudioCtx =
        window.AudioContext ||
        (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = audioCtxRef.current ?? new AudioCtx();
      audioCtxRef.current = ctx;

      const source = ctx.createMediaElementSource(el);
      const analyser = ctx.createAnalyser();
      analyser.fftSize = 512;
      analyser.smoothingTimeConstant = 0.78;

      const streamDest = ctx.createMediaStreamDestination();
      source.connect(analyser);
      analyser.connect(ctx.destination);
      analyser.connect(streamDest);

      audioSourceNodeRef.current = source;
      analyserRef.current = analyser;
      audioDestRef.current = streamDest;
      freqBinsRef.current = new Uint8Array(new ArrayBuffer(analyser.frequencyBinCount));
      audioSourceConnectedRef.current = el;
    } catch {
      // Ignore if browser restricts Web Audio in current context
    }
  }, [audioObjectUrl, audioRef, disconnectWebAudioNodes]);

  useEffect(() => {
    unmountedRef.current = false;
    return () => {
      unmountedRef.current = true;
      if (recordTimerRef.current) {
        clearInterval(recordTimerRef.current);
        recordTimerRef.current = null;
      }
      if (exportNoteTimerRef.current) {
        clearTimeout(exportNoteTimerRef.current);
        exportNoteTimerRef.current = null;
      }
      const recorder = recorderRef.current;
      if (recorder) {
        recorder.ondataavailable = null;
        recorder.onstop = null;
        if (recorder.state !== 'inactive') {
          try {
            recorder.stop();
          } catch {
            // Ignore stop error on unmount
          }
        }
        recorderRef.current = null;
      }
      stopCaptureStream();
      disconnectWebAudioNodes();
      if (audioCtxRef.current) {
        void audioCtxRef.current.close().catch(() => {});
        audioCtxRef.current = null;
      }
    };
  }, [stopCaptureStream, disconnectWebAudioNodes]);

  useEffect(() => {
    const el = audioRef.current;
    if (!el || !audioObjectUrl) {
      setLiveFftActive(false);
      return;
    }
    el.muted = muted;
    if (isPlaying) {
      ensureWebAudioGraph();
      if (Math.abs(el.currentTime - currentTime) > 0.35) {
        el.currentTime = currentTime;
      }
      el.play()
        .then(() => {
          if (!unmountedRef.current) setLiveFftActive(true);
        })
        .catch(() => {
          if (!unmountedRef.current) setLiveFftActive(false);
        });
    } else {
      el.pause();
      setLiveFftActive(false);
    }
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
      if (!blob || unmountedRef.current) return;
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
    const recorder = recorderRef.current;
    const stream = captureStreamRef.current;
    if (recorderRef.current === recorder) {
      recorderRef.current = null;
    }
    if (recorder && recorder.state !== 'inactive') {
      try {
        recorder.stop();
      } catch {
        // Ignore stop error
      }
    }
    stopCaptureStream(stream);
    if (!unmountedRef.current) {
      setRecordingSecLeft(null);
    }
  }, [stopCaptureStream]);

  const toggleRecordWebm = useCallback(() => {
    if (recordingSecLeft !== null) {
      stopRecording();
      return;
    }
    const canvas = canvasRef.current;
    if (!canvas || !comp || typeof MediaRecorder === 'undefined' || !canvas.captureStream) {
      showExportNote('当前浏览器不支持 Canvas MediaRecorder 录屏', 3000);
      return;
    }

    let localStream: MediaStream | null = null;
    try {
      const videoStream = canvas.captureStream(30);
      localStream = videoStream;
      captureStreamRef.current = videoStream;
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
      const localRecorder = recorder;
      const chunks: BlobPart[] = [];

      recorder.ondataavailable = (ev) => {
        if (ev.data && ev.data.size > 0) chunks.push(ev.data);
      };
      recorder.onstop = () => {
        stopCaptureStream(localStream);
        if (recorderRef.current === localRecorder) {
          recorderRef.current = null;
        }
        if (unmountedRef.current) return;
        const blob = new Blob(chunks, { type: mimeType || 'video/webm' });
        if (blob.size > 0) {
          const safe = comp.name.replace(/[^a-zA-Z0-9._\-\u4e00-\u9fa5]/g, '_');
          triggerBlobDownload(blob, `${safe}_preview.webm`);
          showExportNote('已导出 WebM 预览视频', 2500);
        }
      };

      onRestartForRecord();
      recorder.start(200);
      recorderRef.current = localRecorder;

      const startedAt = Date.now();
      setRecordingSecLeft(RECORD_MAX_SEC);
      recordTimerRef.current = setInterval(() => {
        if (unmountedRef.current || recorderRef.current !== localRecorder) {
          if (recordTimerRef.current) {
            clearInterval(recordTimerRef.current);
            recordTimerRef.current = null;
          }
          return;
        }
        const elapsed = (Date.now() - startedAt) / 1000;
        const left = Math.max(0, RECORD_MAX_SEC - elapsed);
        if (left <= 0.05) {
          stopRecording();
        } else {
          setRecordingSecLeft(Number(left.toFixed(1)));
        }
      }, 150);
    } catch {
      stopCaptureStream(localStream);
      showExportNote('启动录屏失败，请重试', 2500);
    }
  }, [
    recordingSecLeft,
    stopRecording,
    stopCaptureStream,
    showExportNote,
    canvasRef,
    comp,
    audioObjectUrl,
    muted,
    ensureWebAudioGraph,
    onRestartForRecord,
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
