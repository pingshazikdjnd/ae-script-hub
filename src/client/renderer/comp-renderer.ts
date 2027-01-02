import type {
  AnimatedPropIR,
  BlendingModeIR,
  CompIR,
  EasingKind,
  KeyframeIR,
  LayerEffectIR,
  LayerIR,
  ShapeGroupIR,
  ShapeItemIR,
  TextDataIR,
} from '../../shared/types.ts';
import { SAFE_MATH, evaluateSafeExpression } from './safe-expr.ts';

export interface ExprContext {
  duration: number;
  width: number;
  height: number;
  frameDuration: number;
  freqBins: Uint8Array | null;
  sampleRate: number;
}

export interface RenderCompOptions {
  hiddenLayerIds?: ReadonlySet<string>;
  soloLayerId?: string | null;
  highlightedLayerId?: string | null;
  isPlaying?: boolean;
}

export function computeAudioSyncedCompTime(audioTime: number, compDuration: number): number {
  if (!Number.isFinite(audioTime) || audioTime < 0 || !Number.isFinite(compDuration) || compDuration <= 0) {
    return 0;
  }
  return audioTime % compDuration;
}

export function computeVideoSourceTime(
  compTime: number,
  layerStartTime = 0,
  videoDuration = 0,
  loop = true,
): number {
  const local = Math.max(0, compTime - layerStartTime);
  if (videoDuration <= 0.05) return local;
  if (loop) return local % videoDuration;
  return Math.min(videoDuration, local);
}

export function computeDropShadowOffset(
  directionDeg: number,
  distance: number,
): { dx: number; dy: number } {
  const rad = (directionDeg * Math.PI) / 180;
  return {
    dx: Math.sin(rad) * distance,
    dy: -Math.cos(rad) * distance,
  };
}

export function buildEffectFilter(effects?: LayerEffectIR[]): string {
  if (!effects || effects.length === 0) return 'none';
  let blurPx = 0;
  for (const eff of effects) {
    if (!eff.enabled) continue;
    if (eff.kind === 'gaussianBlur' && eff.blurriness && eff.blurriness > 0) {
      // AE Blurriness ~ 2.2x CSS gaussian sigma visually
      blurPx += Math.min(80, eff.blurriness * 0.45);
    }
  }
  return blurPx > 0.05 ? `blur(${blurPx.toFixed(2)}px)` : 'none';
}

export function resolveMatteLayer(comp: CompIR, layerIndex: number, layer: LayerIR): LayerIR | null {
  if (!layer.trackMatteType || layer.trackMatteType === 'none') return null;
  if (layer.trackMatteLayerId) {
    return comp.layers.find((l) => l.id === layer.trackMatteLayerId) ?? null;
  }
  // Classic AE order: comp.layers is bottom-to-top, so index + 1 is the layer immediately above
  return comp.layers[layerIndex + 1] ?? null;
}

let scratchLayerCanvas: HTMLCanvasElement | null = null;
let scratchMatteCanvas: HTMLCanvasElement | null = null;

function getScratchCanvas(slot: 'layer' | 'matte', width: number, height: number): HTMLCanvasElement | null {
  if (typeof document === 'undefined') return null;
  let canvas = slot === 'layer' ? scratchLayerCanvas : scratchMatteCanvas;
  if (!canvas) {
    canvas = document.createElement('canvas');
    if (slot === 'layer') scratchLayerCanvas = canvas;
    else scratchMatteCanvas = canvas;
  }
  if (canvas.width !== width) canvas.width = width;
  if (canvas.height !== height) canvas.height = height;
  return canvas;
}

export function toCanvasCompositeOp(mode?: BlendingModeIR): GlobalCompositeOperation {
  switch (mode) {
    case 'add':
      return 'lighter';
    case 'screen':
      return 'screen';
    case 'multiply':
      return 'multiply';
    case 'overlay':
      return 'overlay';
    case 'darken':
      return 'darken';
    case 'lighten':
      return 'lighten';
    default:
      return 'source-over';
  }
}

const IMAGE_CACHE_LIMIT = 12;
const VIDEO_CACHE_LIMIT = 6;

interface CachedImageEntry {
  img: HTMLImageElement;
  onReady: () => void;
}

interface CachedVideoEntry {
  vid: HTMLVideoElement;
  onReady: () => void;
  handleReady: () => void;
}

const imageElementCache = new Map<string, CachedImageEntry>();
const videoElementCache = new Map<string, CachedVideoEntry>();

function disposeImageEntry(entry: CachedImageEntry): void {
  entry.img.onload = null;
  entry.img.onerror = null;
}

function disposeVideoEntry(entry: CachedVideoEntry): void {
  try {
    entry.vid.pause();
    entry.vid.removeEventListener('loadeddata', entry.handleReady);
    entry.vid.removeEventListener('seeked', entry.handleReady);
    entry.vid.removeAttribute('src');
    entry.vid.load();
  } catch {
    // Ignore DOM cleanup errors during teardown
  }
}

export function pauseCachedVideos(): void {
  for (const entry of videoElementCache.values()) {
    try {
      if (!entry.vid.paused) entry.vid.pause();
    } catch {
      // Ignore video pause errors
    }
  }
}

export function releaseMediaCache(): void {
  for (const entry of videoElementCache.values()) {
    disposeVideoEntry(entry);
  }
  videoElementCache.clear();
  for (const entry of imageElementCache.values()) {
    disposeImageEntry(entry);
  }
  imageElementCache.clear();
}

export function isAllowedRenderImageUrl(url: string): boolean {
  if (typeof url !== 'string' || !url) return false;
  if (/^data:image\/svg/i.test(url)) return false;
  return (
    (/^data:image\/(png|jpeg|webp|gif|bmp|avif);base64,/i.test(url) && !/[<>"']/.test(url)) ||
    url.startsWith('blob:')
  );
}

function hasVideoPathTraversal(url: string): boolean {
  const pathname = url.split(/[?#]/, 1)[0];
  if (url.includes('\\') || pathname.includes('\\') || /%2e%2e/i.test(pathname)) {
    return true;
  }
  for (const seg of pathname.split('/')) {
    if (seg === '.' || seg === '..') return true;
    try {
      const dec = decodeURIComponent(seg);
      if (dec === '.' || dec === '..' || dec.includes('\\') || dec.includes('/')) {
        return true;
      }
    } catch {
      return true;
    }
  }
  return false;
}

export function isAllowedRenderVideoUrl(url: string): boolean {
  if (typeof url !== 'string' || !url) return false;
  return (
    url.startsWith('blob:') ||
    (/^\/api\/(?:vfx|scripts)\//.test(url) && !hasVideoPathTraversal(url))
  );
}

function getCachedImage(
  dataUrl: string,
  onReady: () => void,
  activeImageUrls?: ReadonlySet<string>,
): HTMLImageElement | null {
  if (!isAllowedRenderImageUrl(dataUrl)) return null;
  let entry = imageElementCache.get(dataUrl);
  if (entry) {
    entry.onReady = onReady;
    imageElementCache.delete(dataUrl);
    imageElementCache.set(dataUrl, entry);
  } else {
    if (imageElementCache.size >= IMAGE_CACHE_LIMIT) {
      for (const oldestKey of Array.from(imageElementCache.keys())) {
        if (imageElementCache.size < IMAGE_CACHE_LIMIT) break;
        if (activeImageUrls?.has(oldestKey)) continue;
        const oldEntry = imageElementCache.get(oldestKey);
        imageElementCache.delete(oldestKey);
        if (oldEntry) disposeImageEntry(oldEntry);
      }
    }
    const img = new Image();
    entry = { img, onReady };
    const captured = entry;
    img.onload = () => captured.onReady();
    img.src = dataUrl;
    imageElementCache.set(dataUrl, entry);
  }
  return entry.img.complete && entry.img.naturalWidth > 0 ? entry.img : null;
}

function getSyncedVideo(
  videoUrl: string,
  targetTime: number,
  isPlaying: boolean,
  loop: boolean,
  onReady: () => void,
  activeVideoUrls?: ReadonlySet<string>,
): HTMLVideoElement | null {
  if (typeof document === 'undefined' || !isAllowedRenderVideoUrl(videoUrl)) return null;
  let entry = videoElementCache.get(videoUrl);
  if (entry) {
    entry.onReady = onReady;
    videoElementCache.delete(videoUrl);
    videoElementCache.set(videoUrl, entry);
  } else {
    if (videoElementCache.size >= VIDEO_CACHE_LIMIT) {
      for (const cachedKey of Array.from(videoElementCache.keys())) {
        if (videoElementCache.size < VIDEO_CACHE_LIMIT) break;
        if (activeVideoUrls?.has(cachedKey)) continue;
        const oldEntry = videoElementCache.get(cachedKey);
        videoElementCache.delete(cachedKey);
        if (oldEntry) disposeVideoEntry(oldEntry);
      }
    }
    const vid = document.createElement('video');
    vid.muted = true;
    vid.playsInline = true;
    vid.preload = 'auto';
    vid.crossOrigin = 'anonymous';
    vid.loop = loop;
    const createdEntry: CachedVideoEntry = {
      vid,
      onReady,
      handleReady: () => {
        createdEntry.onReady();
      },
    };
    entry = createdEntry;
    vid.addEventListener('loadeddata', entry.handleReady);
    vid.addEventListener('seeked', entry.handleReady);
    vid.src = videoUrl;
    videoElementCache.set(videoUrl, entry);
  }

  const { vid } = entry;
  vid.loop = loop;

  if (vid.readyState >= 1) {
    const dur = Number.isFinite(vid.duration) && vid.duration > 0 ? vid.duration : 0;
    const clampedTarget = dur > 0 ? Math.max(0, Math.min(dur - 0.01, targetTime)) : Math.max(0, targetTime);
    const drift = Math.abs(vid.currentTime - clampedTarget);
    if (isPlaying) {
      if (vid.paused) {
        vid.play().catch(() => {});
      }
      if (drift > 0.22 && !vid.seeking) {
        try {
          vid.currentTime = clampedTarget;
        } catch {
          // Ignore seek errors while buffering
        }
      }
    } else {
      if (!vid.paused) vid.pause();
      if (drift > 0.04 && !vid.seeking) {
        try {
          vid.currentTime = clampedTarget;
        } catch {
          // Ignore seek errors while buffering
        }
      }
    }
  }

  return vid.readyState >= 2 && vid.videoWidth > 0 ? vid : null;
}

export function rgbCss(c: [number, number, number], alpha = 1): string {
  const r = Math.round(Math.max(0, Math.min(1, c[0])) * 255);
  const g = Math.round(Math.max(0, Math.min(1, c[1])) * 255);
  const b = Math.round(Math.max(0, Math.min(1, c[2])) * 255);
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

export function applyEase(t: number, easing: EasingKind): number {
  const x = Math.max(0, Math.min(1, t));
  switch (easing) {
    case 'hold':
      return 0;
    case 'linear':
      return x;
    case 'easeIn':
      return x * x * x;
    case 'easeOut':
      return 1 - Math.pow(1 - x, 3);
    case 'easeInOut':
    default:
      return x < 0.5 ? 4 * x * x * x : 1 - Math.pow(-2 * x + 2, 3) / 2;
  }
}

/**
 * Sample logarithmic frequency band (40Hz - 10kHz) from Web Audio AnalyserNode FFT bins.
 * Returns normalized energy in [0, 1].
 */
export function sampleLogSpectrumBand(
  freqBins: Uint8Array | null,
  sampleRate: number,
  bandIndex: number,
  totalBands: number,
): number {
  if (!freqBins || freqBins.length === 0 || totalBands <= 0) return 0;
  const nyquist = sampleRate / 2;
  const fMin = 40;
  const fMax = Math.min(10000, nyquist * 0.92);
  const frac0 = bandIndex / totalBands;
  const frac1 = (bandIndex + 1) / totalBands;
  const f0 = fMin * Math.pow(fMax / fMin, frac0);
  const f1 = fMin * Math.pow(fMax / fMin, frac1);

  const binCount = freqBins.length;
  const idx0 = Math.max(0, Math.min(binCount - 1, Math.floor((f0 / nyquist) * binCount)));
  const idx1 = Math.max(idx0, Math.min(binCount - 1, Math.ceil((f1 / nyquist) * binCount)));

  let peak = 0;
  let sum = 0;
  const count = idx1 - idx0 + 1;
  for (let i = idx0; i <= idx1; i++) {
    const v = freqBins[i] / 255;
    sum += v;
    if (v > peak) peak = v;
  }
  const avg = sum / count;
  const raw = avg * 0.55 + peak * 0.45;
  const tilt = 1 + 0.55 * frac0;
  return Math.max(0, Math.min(1, Math.pow(raw, 0.72) * tilt));
}

export function evalSafeExpression(
  expr: string,
  time: number,
  fallbackValue: unknown,
  compCtx: ExprContext,
  textKeyframes?: KeyframeIR<TextDataIR>[],
): unknown {
  const wiggle = (freq: number, amp: number) => {
    const dx = Math.sin(time * freq * Math.PI * 2) * amp;
    const dy = Math.cos(time * freq * Math.PI * 1.618) * amp;
    if (Array.isArray(fallbackValue)) {
      return [(Number(fallbackValue[0]) || 0) + dx, (Number(fallbackValue[1]) || 0) + dy];
    }
    return (Number(fallbackValue) || 0) + dx;
  };
  const linear = (t: number, tMin: number, tMax: number, v1: number, v2: number) => {
    const p = Math.max(0, Math.min(1, (t - tMin) / (tMax - tMin || 1)));
    return v1 + (v2 - v1) * p;
  };
  const clamp = (v: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, v));
  const audioSpectrum = (bandIdx: number, totalBands = 32) =>
    sampleLogSpectrumBand(compCtx.freqBins, compCtx.sampleRate, bandIdx, totalBands);

  const sourceRectAtTime = () => ({ width: 0, height: 0, left: 0, top: 0 });
  const kfs = textKeyframes ?? [];
  const nearestKey = (t: number) => {
    if (kfs.length === 0) return { time: 0, index: 1 };
    let bestIdx = 0;
    let bestDist = Infinity;
    for (let i = 0; i < kfs.length; i++) {
      const d = Math.abs(kfs[i].time - t);
      if (d < bestDist) {
        bestDist = d;
        bestIdx = i;
      }
    }
    return { time: kfs[bestIdx].time, index: bestIdx + 1 };
  };
  const key = (index: number) => ({ time: kfs[Math.max(0, index - 1)]?.time ?? 0, index });

  const thisComp = {
    duration: compCtx.duration,
    width: compCtx.width,
    height: compCtx.height,
    frameDuration: compCtx.frameDuration,
  };
  const thisLayer = { sourceRectAtTime };
  const textObj = {
    sourceText: {
      numKeys: kfs.length,
      nearestKey,
      key,
    },
  };

  return evaluateSafeExpression(
    expr,
    {
      bindings: {
        time,
        value: fallbackValue,
        thisComp,
        thisLayer,
        text: textObj,
        Math: SAFE_MATH,
        wiggle,
        linear,
        clamp,
        audioSpectrum,
      },
      extraNativeFns: [
        wiggle,
        linear,
        clamp,
        audioSpectrum,
        sourceRectAtTime,
        nearestKey,
        key,
      ] as ((...args: never[]) => unknown)[],
    },
    fallbackValue,
  );
}

export function sampleNumber(
  prop: AnimatedPropIR<number>,
  time: number,
  compCtx: ExprContext,
  textKfs?: KeyframeIR<TextDataIR>[],
): number {
  let base = prop.value;
  const kfs = prop.keyframes;
  if (kfs.length > 0) {
    if (time <= kfs[0].time) {
      base = kfs[0].value;
    } else if (time >= kfs[kfs.length - 1].time) {
      base = kfs[kfs.length - 1].value;
    } else {
      for (let i = 0; i < kfs.length - 1; i++) {
        const a = kfs[i];
        const b = kfs[i + 1];
        if (time >= a.time && time <= b.time) {
          const frac = (time - a.time) / (b.time - a.time || 1);
          const eased = applyEase(frac, a.easing);
          base = a.value + (b.value - a.value) * eased;
          break;
        }
      }
    }
  }
  if (prop.expression) {
    const evaluated = evalSafeExpression(prop.expression, time, base, compCtx, textKfs);
    if (typeof evaluated === 'number' && Number.isFinite(evaluated)) return evaluated;
  }
  return base;
}

export function sampleVec2(
  prop: AnimatedPropIR<[number, number]>,
  time: number,
  compCtx: ExprContext,
  textKfs?: KeyframeIR<TextDataIR>[],
): [number, number] {
  let base: [number, number] = prop.value;
  const kfs = prop.keyframes;
  if (kfs.length > 0) {
    if (time <= kfs[0].time) {
      base = kfs[0].value;
    } else if (time >= kfs[kfs.length - 1].time) {
      base = kfs[kfs.length - 1].value;
    } else {
      for (let i = 0; i < kfs.length - 1; i++) {
        const a = kfs[i];
        const b = kfs[i + 1];
        if (time >= a.time && time <= b.time) {
          const frac = (time - a.time) / (b.time - a.time || 1);
          const eased = applyEase(frac, a.easing);
          base = [
            a.value[0] + (b.value[0] - a.value[0]) * eased,
            a.value[1] + (b.value[1] - a.value[1]) * eased,
          ];
          break;
        }
      }
    }
  }
  if (prop.expression) {
    const evaluated = evalSafeExpression(prop.expression, time, base, compCtx, textKfs);
    if (
      Array.isArray(evaluated) &&
      evaluated.length >= 2 &&
      typeof evaluated[0] === 'number' &&
      Number.isFinite(evaluated[0]) &&
      typeof evaluated[1] === 'number' &&
      Number.isFinite(evaluated[1])
    ) {
      return [evaluated[0], evaluated[1]];
    }
  }
  return base;
}

function sampleTextData(layer: LayerIR, time: number): TextDataIR | undefined {
  const kfs = layer.textKeyframes;
  if (!kfs || kfs.length === 0) return layer.textData;
  let chosen = kfs[0].value;
  for (let i = 0; i < kfs.length; i++) {
    if (kfs[i].time <= time + 0.0001) {
      chosen = kfs[i].value;
    } else {
      break;
    }
  }
  return chosen;
}

function drawRoundedRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number,
) {
  const rad = Math.max(0, Math.min(r, w / 2, h / 2));
  ctx.beginPath();
  ctx.moveTo(x + rad, y);
  ctx.lineTo(x + w - rad, y);
  ctx.quadraticCurveTo(x + w, y, x + w, y + rad);
  ctx.lineTo(x + w, y + h - rad);
  ctx.quadraticCurveTo(x + w, y + h, x + w - rad, y + h);
  ctx.lineTo(x + rad, y + h);
  ctx.quadraticCurveTo(x, y + h, x, y + h - rad);
  ctx.lineTo(x, y + rad);
  ctx.quadraticCurveTo(x, y, x + rad, y);
  ctx.closePath();
}

function renderShapeItems(ctx: CanvasRenderingContext2D, items: ShapeItemIR[]) {
  const fill = items.find((s) => s.kind === 'fill');
  const stroke = items.find((s) => s.kind === 'stroke');
  const trim = items.find((s) => s.kind === 'trim');
  const geometries = items.filter((s) => s.kind === 'rect' || s.kind === 'ellipse' || s.kind === 'path');

  for (const geom of geometries) {
    if (geom.kind === 'path') {
      const verts = geom.vertices ?? [];
      if (verts.length < 2) continue;
      const inT = geom.inTangents ?? [];
      const outT = geom.outTangents ?? [];
      const closed = geom.closed !== false;

      ctx.beginPath();
      ctx.moveTo(verts[0][0], verts[0][1]);
      const segCount = closed ? verts.length : verts.length - 1;
      for (let i = 0; i < segCount; i++) {
        const nextIdx = (i + 1) % verts.length;
        const p0 = verts[i];
        const p1 = verts[nextIdx];
        const o0 = outT[i] ?? [0, 0];
        const i1 = inT[nextIdx] ?? [0, 0];
        const hasTangent = o0[0] !== 0 || o0[1] !== 0 || i1[0] !== 0 || i1[1] !== 0;
        if (hasTangent) {
          ctx.bezierCurveTo(
            p0[0] + o0[0],
            p0[1] + o0[1],
            p1[0] + i1[0],
            p1[1] + i1[1],
            p1[0],
            p1[1],
          );
        } else {
          ctx.lineTo(p1[0], p1[1]);
        }
      }
      if (closed) ctx.closePath();
    } else if (geom.kind === 'rect') {
      const [w, h] = geom.size ?? [120, 120];
      const [gx, gy] = geom.position ?? [0, 0];
      drawRoundedRect(ctx, gx - w / 2, gy - h / 2, w, h, geom.roundness ?? 0);
    } else {
      const [w, h] = geom.size ?? [120, 120];
      const [gx, gy] = geom.position ?? [0, 0];
      const rx = Math.abs(w / 2);
      const ry = Math.abs(h / 2);
      ctx.beginPath();
      if (trim) {
        const startPct = (trim.trimStart ?? 0) / 100;
        const endPct = (trim.trimEnd ?? 100) / 100;
        const offsetRad = ((trim.trimOffset ?? 0) * Math.PI) / 180;
        const a0 = -Math.PI / 2 + offsetRad + startPct * Math.PI * 2;
        const a1 = -Math.PI / 2 + offsetRad + endPct * Math.PI * 2;
        ctx.ellipse(gx, gy, rx, ry, 0, a0, a1);
      } else {
        ctx.ellipse(gx, gy, rx, ry, 0, 0, Math.PI * 2);
      }
    }

    if (fill) {
      ctx.fillStyle = rgbCss(fill.color ?? [0.35, 0.62, 1], (fill.opacity ?? 100) / 100);
      ctx.fill();
    }
    if (stroke) {
      ctx.strokeStyle = rgbCss(stroke.color ?? [1, 1, 1], (stroke.opacity ?? 100) / 100);
      ctx.lineWidth = stroke.strokeWidth ?? 2;
      ctx.lineCap = geom.kind === 'path' ? 'round' : 'butt';
      ctx.lineJoin = 'round';
      ctx.stroke();
    }
  }
}

function renderShapeGroup(ctx: CanvasRenderingContext2D, group: ShapeGroupIR) {
  if (group.subgroups && group.subgroups.length > 0) {
    for (let i = group.subgroups.length - 1; i >= 0; i--) {
      renderShapeGroup(ctx, group.subgroups[i]);
    }
  }
  if (group.items.length > 0) {
    renderShapeItems(ctx, group.items);
  }
}

const MAX_RENDER_TEXT_LINES = 200;

export function estimateLayerBounds(
  layer: LayerIR,
  time: number,
  compCtx: ExprContext,
): { x: number; y: number; w: number; h: number } {
  if (layer.kind === 'solid' || layer.kind === 'image' || layer.kind === 'video') {
    return {
      x: 0,
      y: 0,
      w: layer.width ?? compCtx.width,
      h: layer.height ?? compCtx.height,
    };
  }
  if (layer.kind === 'text') {
    const td = sampleTextData(layer, time);
    const fs = td?.fontSize ?? 42;
    const lines = (td?.text || 'Text').split(/\r?\n/, MAX_RENDER_TEXT_LINES);
    const lineCount = Math.min(lines.length, MAX_RENDER_TEXT_LINES);
    let maxChars = 2;
    for (let i = 0; i < lineCount; i++) {
      if (lines[i].length > maxChars) maxChars = lines[i].length;
    }
    const estW = Math.min(compCtx.width, maxChars * fs * 0.65);
    const estH = Math.max(fs * 1.2, lineCount * fs * 1.25);
    if (td?.justification === 'left') return { x: 0, y: -fs, w: estW, h: estH };
    if (td?.justification === 'right') return { x: -estW, y: -estH / 2, w: estW, h: estH };
    return { x: -estW / 2, y: -estH / 2, w: estW, h: estH };
  }
  if (layer.kind === 'null') {
    return { x: -24, y: -24, w: 48, h: 48 };
  }
  // Shape layer rough bounds from items
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  const scanItems = (items: ShapeItemIR[]) => {
    for (const it of items) {
      if (it.kind === 'rect' || it.kind === 'ellipse') {
        const [w, h] = it.size ?? [120, 120];
        const [gx, gy] = it.position ?? [0, 0];
        minX = Math.min(minX, gx - w / 2);
        maxX = Math.max(maxX, gx + w / 2);
        minY = Math.min(minY, gy - h / 2);
        maxY = Math.max(maxY, gy + h / 2);
      } else if (it.kind === 'path' && it.vertices) {
        for (const [vx, vy] of it.vertices) {
          minX = Math.min(minX, vx);
          maxX = Math.max(maxX, vx);
          minY = Math.min(minY, vy);
          maxY = Math.max(maxY, vy);
        }
      }
    }
  };
  const scanGroup = (g: ShapeGroupIR) => {
    scanItems(g.items);
    g.subgroups?.forEach(scanGroup);
  };
  if (layer.shapeGroups) layer.shapeGroups.forEach(scanGroup);
  if (layer.shapes) scanItems(layer.shapes);
  if (Number.isFinite(minX) && Number.isFinite(maxX)) {
    return { x: minX - 10, y: minY - 10, w: Math.max(32, maxX - minX + 20), h: Math.max(32, maxY - minY + 20) };
  }
  return { x: -100, y: -100, w: 200, h: 200 };
}

function drawLayerGeometry(
  ctx: CanvasRenderingContext2D,
  layer: LayerIR,
  time: number,
  compCtx: ExprContext,
  onImageLoaded: () => void,
  isPlaying = true,
  activeVideoUrls?: ReadonlySet<string>,
  activeImageUrls?: ReadonlySet<string>,
) {
  if (layer.kind === 'solid') {
    const w = layer.width ?? compCtx.width;
    const h = layer.height ?? compCtx.height;
    ctx.fillStyle = rgbCss(layer.color ?? [0.1, 0.1, 0.14]);
    ctx.fillRect(0, 0, w, h);
  } else if (layer.kind === 'image' && layer.imageDataUrl) {
    const w = layer.width ?? 720;
    const h = layer.height ?? 720;
    const img = getCachedImage(layer.imageDataUrl, onImageLoaded, activeImageUrls);
    if (img) {
      ctx.drawImage(img, 0, 0, w, h);
    } else {
      ctx.fillStyle = '#1f2622';
      ctx.fillRect(0, 0, w, h);
    }
  } else if (layer.kind === 'video') {
    const w = layer.width ?? compCtx.width;
    const h = layer.height ?? compCtx.height;
    if (layer.videoUrl) {
      const srcTime = computeVideoSourceTime(
        time,
        layer.startTime ?? layer.inPoint,
        layer.videoDuration ?? 0,
        layer.videoLoop !== false,
      );
      const vid = getSyncedVideo(
        layer.videoUrl,
        srcTime,
        isPlaying,
        layer.videoLoop !== false,
        onImageLoaded,
        activeVideoUrls,
      );
      if (vid) {
        ctx.drawImage(vid, 0, 0, w, h);
      } else {
        ctx.fillStyle = 'rgba(14, 18, 28, 0.5)';
        ctx.fillRect(0, 0, w, h);
      }
    } else {
      // Subtle animated placeholder when script references an unbundled local video clip
      const outerRadius = Math.max(1, Math.max(w, h) * 0.55);
      const innerRadius = Math.max(0.5, Math.min(20, outerRadius * 0.25));
      const grad = ctx.createRadialGradient(
        w * (0.5 + Math.sin(time * 0.9) * 0.12),
        h * (0.5 + Math.cos(time * 0.7) * 0.12),
        innerRadius,
        w * 0.5,
        h * 0.5,
        outerRadius,
      );
      grad.addColorStop(0, 'rgba(56, 189, 248, 0.28)');
      grad.addColorStop(1, 'rgba(0, 0, 0, 0)');
      ctx.fillStyle = grad;
      ctx.fillRect(0, 0, w, h);
      ctx.strokeStyle = 'rgba(56, 189, 248, 0.45)';
      ctx.lineWidth = 2;
      ctx.setLineDash([10, 8]);
      ctx.strokeRect(12, 12, w - 24, h - 24);
      ctx.setLineDash([]);
      ctx.fillStyle = 'rgba(186, 230, 253, 0.85)';
      ctx.font = '600 22px "Inter", "Microsoft YaHei", sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(`视频特效占位: ${layer.name}（请在素材槽载入 .mp4 / .webm）`, w / 2, h / 2);
    }
  } else if (layer.kind === 'shape') {
    if (layer.shapeGroups && layer.shapeGroups.length > 0) {
      for (let i = layer.shapeGroups.length - 1; i >= 0; i--) {
        renderShapeGroup(ctx, layer.shapeGroups[i]);
      }
    } else if (layer.shapes && layer.shapes.length > 0) {
      renderShapeItems(ctx, layer.shapes);
    }
  } else if (layer.kind === 'text') {
    const td = sampleTextData(layer, time);
    if (td && td.text) {
      const fontStack = td.font
        ? `"${td.font}", "STKaiti", "KaiTi", "PingFang SC", "Microsoft YaHei", sans-serif`
        : `"Inter", "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif`;
      const weight = td.applyStroke ? '700' : '600';
      ctx.fillStyle = rgbCss(td.fillColor);
      ctx.font = `${weight} ${td.fontSize}px ${fontStack}`;
      ctx.textAlign = td.justification ?? 'center';
      ctx.textBaseline = td.justification === 'left' ? 'alphabetic' : 'middle';
      const lines = td.text.split(/\r?\n/, MAX_RENDER_TEXT_LINES);
      const lineCount = Math.min(lines.length, MAX_RENDER_TEXT_LINES);
      const lineHeight = td.fontSize * 1.25;
      const offsetY = td.justification === 'left' ? 0 : ((lineCount - 1) * lineHeight) / 2;
      for (let idx = 0; idx < lineCount; idx++) {
        const line = lines[idx];
        const y = idx * lineHeight - offsetY;
        ctx.fillText(line, 0, y);
        if (td.applyStroke && td.strokeWidth && td.strokeWidth > 0) {
          ctx.strokeStyle = rgbCss(td.strokeColor ?? td.fillColor);
          ctx.lineWidth = td.strokeWidth;
          ctx.strokeText(line, 0, y);
        }
      }
    }
  } else if (layer.kind === 'null') {
    ctx.strokeStyle = 'rgba(255, 110, 110, 0.7)';
    ctx.lineWidth = 1.5;
    ctx.strokeRect(-18, -18, 36, 36);
  }
}

export function applyParentTransformChain(
  ctx: CanvasRenderingContext2D,
  comp: CompIR,
  layer: LayerIR,
  time: number,
  compCtx: ExprContext,
): void {
  const chain: LayerIR[] = [];
  const visited = new Set<string>([layer.id]);
  let cursor: LayerIR | undefined = layer;
  while (cursor?.parentId) {
    if (visited.has(cursor.parentId)) break;
    visited.add(cursor.parentId);
    const parent = comp.layers.find((l) => l.id === cursor!.parentId);
    if (!parent) break;
    chain.push(parent);
    cursor = parent;
  }

  for (let i = chain.length - 1; i >= 0; i--) {
    const p = chain[i];
    const pPos = sampleVec2(p.transform.position, time, compCtx, p.textKeyframes);
    const pAnchor = sampleVec2(p.transform.anchorPoint, time, compCtx, p.textKeyframes);
    const pScale = sampleVec2(p.transform.scale, time, compCtx, p.textKeyframes);
    const pRot = sampleNumber(p.transform.rotation, time, compCtx, p.textKeyframes);
    ctx.translate(pPos[0], pPos[1]);
    ctx.rotate((pRot * Math.PI) / 180);
    ctx.scale(pScale[0] / 100, pScale[1] / 100);
    ctx.translate(-pAnchor[0], -pAnchor[1]);
  }
}

function drawTransformedLayer(
  ctx: CanvasRenderingContext2D,
  comp: CompIR,
  layer: LayerIR,
  time: number,
  compCtx: ExprContext,
  onImageLoaded: () => void,
  spectrumSlot?: { index: number; total: number },
  overrideAlpha?: number,
  isPlaying = true,
  activeVideoUrls?: ReadonlySet<string>,
  activeImageUrls?: ReadonlySet<string>,
) {
  const pos = sampleVec2(layer.transform.position, time, compCtx, layer.textKeyframes);
  const anchor = sampleVec2(layer.transform.anchorPoint, time, compCtx, layer.textKeyframes);
  let scale = sampleVec2(layer.transform.scale, time, compCtx, layer.textKeyframes);
  const rot = sampleNumber(layer.transform.rotation, time, compCtx, layer.textKeyframes);
  const opacity =
    overrideAlpha ??
    Math.max(0, Math.min(100, sampleNumber(layer.transform.opacity, time, compCtx, layer.textKeyframes))) / 100;

  if (spectrumSlot && compCtx.freqBins) {
    const energy = sampleLogSpectrumBand(
      compCtx.freqBins,
      compCtx.sampleRate,
      spectrumSlot.index,
      spectrumSlot.total,
    );
    scale = [scale[0], Math.max(4, energy * 100)];
  }

  if (opacity <= 0.001) return;

  ctx.save();
  ctx.globalAlpha = opacity;
  applyParentTransformChain(ctx, comp, layer, time, compCtx);
  ctx.translate(pos[0], pos[1]);
  ctx.rotate((rot * Math.PI) / 180);
  ctx.scale(scale[0] / 100, scale[1] / 100);
  ctx.translate(-anchor[0], -anchor[1]);
  drawLayerGeometry(
    ctx,
    layer,
    time,
    compCtx,
    onImageLoaded,
    isPlaying,
    activeVideoUrls,
    activeImageUrls,
  );
  ctx.restore();
}

function drawSelectionHighlight(
  ctx: CanvasRenderingContext2D,
  comp: CompIR,
  layer: LayerIR,
  time: number,
  compCtx: ExprContext,
) {
  const pos = sampleVec2(layer.transform.position, time, compCtx, layer.textKeyframes);
  const anchor = sampleVec2(layer.transform.anchorPoint, time, compCtx, layer.textKeyframes);
  const scale = sampleVec2(layer.transform.scale, time, compCtx, layer.textKeyframes);
  const rot = sampleNumber(layer.transform.rotation, time, compCtx, layer.textKeyframes);
  const bounds = estimateLayerBounds(layer, time, compCtx);

  ctx.save();
  ctx.globalCompositeOperation = 'source-over';
  ctx.globalAlpha = 1;
  ctx.filter = 'none';
  applyParentTransformChain(ctx, comp, layer, time, compCtx);
  ctx.translate(pos[0], pos[1]);
  ctx.rotate((rot * Math.PI) / 180);
  ctx.scale(scale[0] / 100, scale[1] / 100);
  ctx.translate(-anchor[0], -anchor[1]);

  ctx.strokeStyle = '#38bdf8';
  ctx.lineWidth = Math.max(1.5, 2 / Math.max(0.25, Math.abs(scale[0]) / 100));
  ctx.setLineDash([8, 5]);
  ctx.strokeRect(bounds.x, bounds.y, bounds.w, bounds.h);
  ctx.setLineDash([]);

  // Corner handles
  const hs = 8;
  ctx.fillStyle = '#38bdf8';
  const corners = [
    [bounds.x, bounds.y],
    [bounds.x + bounds.w, bounds.y],
    [bounds.x, bounds.y + bounds.h],
    [bounds.x + bounds.w, bounds.y + bounds.h],
  ];
  for (const [cx, cy] of corners) {
    ctx.fillRect(cx - hs / 2, cy - hs / 2, hs, hs);
  }

  // Anchor crosshair
  ctx.strokeStyle = '#f43f5e';
  ctx.lineWidth = 2;
  ctx.beginPath();
  ctx.arc(anchor[0], anchor[1], 7, 0, Math.PI * 2);
  ctx.moveTo(anchor[0] - 12, anchor[1]);
  ctx.lineTo(anchor[0] + 12, anchor[1]);
  ctx.moveTo(anchor[0], anchor[1] - 12);
  ctx.lineTo(anchor[0], anchor[1] + 12);
  ctx.stroke();

  ctx.restore();
}

function renderLayer(
  ctx: CanvasRenderingContext2D,
  comp: CompIR,
  layerIndex: number,
  layer: LayerIR,
  time: number,
  compCtx: ExprContext,
  onImageLoaded: () => void,
  spectrumSlot?: { index: number; total: number },
  forceVisible = false,
  isPlaying = true,
  activeVideoUrls?: ReadonlySet<string>,
  activeImageUrls?: ReadonlySet<string>,
) {
  if ((!forceVisible && !layer.enabled) || layer.kind === 'audio' || time < layer.inPoint || time > layer.outPoint) {
    return;
  }

  const opacity =
    Math.max(0, Math.min(100, sampleNumber(layer.transform.opacity, time, compCtx, layer.textKeyframes))) / 100;
  if (opacity <= 0.001) return;

  const activeEffects = (layer.effects ?? []).filter((e) => e.enabled);
  const fillEff = activeEffects.find((e) => e.kind === 'fill');
  const glowEff = activeEffects.find((e) => e.kind === 'glow');
  const dropShadowEff = activeEffects.find((e) => e.kind === 'dropShadow');
  const filterStr = buildEffectFilter(activeEffects);
  const matteLayer = resolveMatteLayer(comp, layerIndex, layer);
  const needsOffscreen = Boolean(fillEff || glowEff || matteLayer);

  if (needsOffscreen) {
    const scratch = getScratchCanvas('layer', comp.width, comp.height);
    const sCtx = scratch?.getContext('2d');
    if (scratch && sCtx) {
      sCtx.clearRect(0, 0, comp.width, comp.height);
      sCtx.save();
      if (filterStr !== 'none') sCtx.filter = filterStr;
      drawTransformedLayer(
        sCtx,
        comp,
        layer,
        time,
        compCtx,
        onImageLoaded,
        spectrumSlot,
        1,
        isPlaying,
        activeVideoUrls,
        activeImageUrls,
      );
      sCtx.restore();

      // Apply Fill effect preserving alpha
      if (fillEff) {
        sCtx.save();
        sCtx.globalCompositeOperation = 'source-atop';
        sCtx.fillStyle = rgbCss(fillEff.fillColor ?? [1, 0, 0], fillEff.fillOpacity ?? 1);
        sCtx.fillRect(0, 0, comp.width, comp.height);
        sCtx.restore();
      }

      // Apply Track Matte (Alpha / Luma / Inverted)
      if (matteLayer && layer.trackMatteType && layer.trackMatteType !== 'none') {
        const matteCanvas = getScratchCanvas('matte', comp.width, comp.height);
        const mCtx = matteCanvas?.getContext('2d');
        if (matteCanvas && mCtx) {
          mCtx.clearRect(0, 0, comp.width, comp.height);
          drawTransformedLayer(
            mCtx,
            comp,
            matteLayer,
            time,
            compCtx,
            onImageLoaded,
            undefined,
            1,
            isPlaying,
            activeVideoUrls,
            activeImageUrls,
          );

          if (layer.trackMatteType === 'luma' || layer.trackMatteType === 'lumaInverted') {
            try {
              const imgData = mCtx.getImageData(0, 0, comp.width, comp.height);
              const d = imgData.data;
              for (let p = 0; p < d.length; p += 4) {
                const lum = Math.round(0.299 * d[p] + 0.587 * d[p + 1] + 0.114 * d[p + 2]);
                d[p + 3] = Math.round((lum * d[p + 3]) / 255);
              }
              mCtx.putImageData(imgData, 0, 0);
            } catch {
              // Fallback to alpha if canvas readback is unavailable
            }
          }

          sCtx.save();
          sCtx.globalCompositeOperation =
            layer.trackMatteType === 'alphaInverted' || layer.trackMatteType === 'lumaInverted'
              ? 'destination-out'
              : 'destination-in';
          sCtx.drawImage(matteCanvas, 0, 0);
          sCtx.restore();
        }
      }

      // Composite into main canvas with opacity, blending mode, and optional drop shadow
      ctx.save();
      ctx.globalAlpha = opacity;
      ctx.globalCompositeOperation = toCanvasCompositeOp(layer.blendingMode);
      if (dropShadowEff) {
        const { dx, dy } = computeDropShadowOffset(
          dropShadowEff.shadowDirection ?? 135,
          dropShadowEff.shadowDistance ?? 12,
        );
        ctx.shadowColor = rgbCss(dropShadowEff.shadowColor ?? [0, 0, 0], dropShadowEff.shadowOpacity ?? 0.6);
        ctx.shadowBlur = Math.max(0, dropShadowEff.shadowSoftness ?? 16);
        ctx.shadowOffsetX = dx;
        ctx.shadowOffsetY = dy;
      }
      ctx.drawImage(scratch, 0, 0);
      ctx.restore();

      // Additive Glow halo pass
      if (glowEff) {
        const radius = Math.max(4, Math.min(90, glowEff.glowRadius ?? 18));
        const intensity = Math.max(0.1, Math.min(3, glowEff.glowIntensity ?? 1.2));
        ctx.save();
        ctx.globalCompositeOperation = 'lighter';
        ctx.globalAlpha = Math.min(1, opacity * intensity * 0.55);
        ctx.filter = `blur(${radius.toFixed(1)}px)`;
        ctx.drawImage(scratch, 0, 0);
        if (intensity > 1.2) {
          ctx.globalAlpha = Math.min(0.85, opacity * (intensity - 1) * 0.45);
          ctx.filter = `blur(${(radius * 0.45).toFixed(1)}px)`;
          ctx.drawImage(scratch, 0, 0);
        }
        ctx.restore();
      }
      return;
    }
  }

  // Fast direct path (no offscreen needed)
  ctx.save();
  ctx.globalCompositeOperation = toCanvasCompositeOp(layer.blendingMode);
  if (filterStr !== 'none') ctx.filter = filterStr;
  if (dropShadowEff) {
    const { dx, dy } = computeDropShadowOffset(
      dropShadowEff.shadowDirection ?? 135,
      dropShadowEff.shadowDistance ?? 12,
    );
    ctx.shadowColor = rgbCss(dropShadowEff.shadowColor ?? [0, 0, 0], dropShadowEff.shadowOpacity ?? 0.6);
    ctx.shadowBlur = Math.max(0, dropShadowEff.shadowSoftness ?? 16);
    ctx.shadowOffsetX = dx;
    ctx.shadowOffsetY = dy;
  }
  drawTransformedLayer(
    ctx,
    comp,
    layer,
    time,
    compCtx,
    onImageLoaded,
    spectrumSlot,
    undefined,
    isPlaying,
    activeVideoUrls,
    activeImageUrls,
  );
  ctx.restore();
}

export function detectSpectrumLayers(comp: CompIR | null): Map<string, { index: number; total: number }> {
  const map = new Map<string, { index: number; total: number }>();
  if (!comp) return map;
  const matched: { id: string; num: number }[] = [];
  for (const l of comp.layers) {
    const m = l.name.match(/(?:频谱柱|频谱|spectrum|eq|bar)\s*[_#-]?\s*(\d+)/i);
    if (m) matched.push({ id: l.id, num: Number(m[1]) || 0 });
  }
  if (matched.length >= 4) {
    matched.sort((a, b) => a.num - b.num);
    matched.forEach((entry, idx) => {
      map.set(entry.id, { index: idx, total: matched.length });
    });
  }
  return map;
}

export function renderCompFrame(
  ctx: CanvasRenderingContext2D,
  comp: CompIR,
  currentTime: number,
  compCtx: ExprContext,
  spectrumLayerMap: Map<string, { index: number; total: number }>,
  onImageLoaded: () => void,
  options?: RenderCompOptions,
): void {
  ctx.fillStyle = rgbCss(comp.bgColor);
  ctx.fillRect(0, 0, comp.width, comp.height);

  // Identify layers consumed as track mattes so classic matte sources don't double-render
  const consumedMatteIds = new Set<string>();
  comp.layers.forEach((layer, idx) => {
    const matte = resolveMatteLayer(comp, idx, layer);
    if (matte) consumedMatteIds.add(matte.id);
  });

  const hidden = options?.hiddenLayerIds;
  const soloId = options?.soloLayerId ?? null;
  const highlightId = options?.highlightedLayerId ?? null;
  const isPlaying = options?.isPlaying ?? true;

  const activeVideoUrls = new Set<string>();
  const activeImageUrls = new Set<string>();
  for (const l of comp.layers) {
    if (l.kind === 'video' && l.videoUrl && isAllowedRenderVideoUrl(l.videoUrl)) {
      activeVideoUrls.add(l.videoUrl);
    }
    if (l.kind === 'image' && l.imageDataUrl && isAllowedRenderImageUrl(l.imageDataUrl)) {
      activeImageUrls.add(l.imageDataUrl);
    }
  }

  for (let i = 0; i < comp.layers.length; i++) {
    const layer = comp.layers[i];
    if (soloId && layer.id !== soloId) continue;
    if (!soloId && hidden?.has(layer.id)) continue;
    if (!soloId && consumedMatteIds.has(layer.id)) continue;

    renderLayer(
      ctx,
      comp,
      i,
      layer,
      currentTime,
      compCtx,
      onImageLoaded,
      spectrumLayerMap.get(layer.id),
      soloId === layer.id,
      isPlaying,
      activeVideoUrls,
      activeImageUrls,
    );
  }

  if (highlightId) {
    const target = comp.layers.find((l) => l.id === highlightId);
    if (target && currentTime >= target.inPoint && currentTime <= target.outPoint) {
      drawSelectionHighlight(ctx, comp, target, currentTime, compCtx);
    }
  }
}

export function formatTimecode(sec: number, fps: number): string {
  const safeSec = Number.isFinite(sec) ? Math.max(0, sec) : 0;
  const safeFps = Number.isFinite(fps) && fps > 0 ? fps : 30;
  const fpsInt = Math.max(1, Math.round(safeFps || 30));
  const totalFrames = Math.floor(safeSec * fpsInt + 1e-9);
  const f = totalFrames % fpsInt;
  const totalSeconds = Math.floor(totalFrames / fpsInt);
  const s = totalSeconds % 60;
  const m = Math.floor(totalSeconds / 60);
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}:${String(f).padStart(2, '0')}`;
}
