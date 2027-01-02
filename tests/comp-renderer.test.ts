import { describe, expect, it, vi } from 'vitest';
import {
  applyEase,
  buildEffectFilter,
  computeDropShadowOffset,
  computeVideoSourceTime,
  detectSpectrumLayers,
  estimateLayerBounds,
  evalSafeExpression,
  formatTimecode,
  renderCompFrame,
  resolveMatteLayer,
  sampleLogSpectrumBand,
  sampleNumber,
  type ExprContext,
} from '../src/client/renderer/comp-renderer.ts';
import type { CompIR, LayerIR } from '../src/shared/types.ts';

const baseCtx: ExprContext = {
  duration: 10,
  width: 1920,
  height: 1080,
  frameDuration: 1 / 30,
  freqBins: null,
  sampleRate: 44100,
};

describe('comp-renderer (interpolation, safe expressions, FFT, timecode)', () => {
  it('evaluates linear/hold/easeInOut keyframes accurately', () => {
    expect(applyEase(0.5, 'linear')).toBe(0.5);
    expect(applyEase(0.9, 'hold')).toBe(0);
    expect(applyEase(0.5, 'easeInOut')).toBeCloseTo(0.5, 4);

    const val = sampleNumber(
      {
        value: 0,
        keyframes: [
          { time: 0, value: 0, easing: 'linear' },
          { time: 2, value: 100, easing: 'linear' },
        ],
      },
      1,
      baseCtx,
    );
    expect(val).toBeCloseTo(50, 4);
  });

  it('evaluates IIFE and multi-statement AE expressions while blocking unsafe globals', () => {
    const iife = `(function(){ var p = clamp(time / thisComp.duration, 0, 1); return [100 * p, 100]; })()`;
    expect(evalSafeExpression(iife, 2.5, [0, 100], baseCtx)).toEqual([25, 100]);

    const multi = `var s = 100 + Math.sin(0) * 10; [s, s];`;
    expect(evalSafeExpression(multi, 0, [50, 50], baseCtx)).toEqual([100, 100]);

    // Must block access to window / fetch
    expect(evalSafeExpression('window.location', 0, 42, baseCtx)).toBe(42);
    expect(evalSafeExpression('fetch("https://x")', 0, 42, baseCtx)).toBe(42);
  });

  it('samples logarithmic FFT spectrum bands and detects spectrum bar layers', () => {
    const bins = new Uint8Array(256).fill(180);
    const energy = sampleLogSpectrumBand(bins, 44100, 10, 57);
    expect(energy).toBeGreaterThan(0.5);
    expect(energy).toBeLessThanOrEqual(1);

    const mockComp = {
      id: 'c1',
      name: 'Viz',
      width: 1920,
      height: 1080,
      duration: 30,
      frameRate: 30,
      bgColor: [0, 0, 0] as [number, number, number],
      layers: [1, 2, 3, 4, 5].map((n) => ({
        id: `l-${n}`,
        index: n,
        name: `⑦ 频谱柱 ${n}`,
        kind: 'solid' as const,
        enabled: true,
        inPoint: 0,
        outPoint: 30,
        transform: {
          anchorPoint: { value: [0, 0] as [number, number], keyframes: [] },
          position: { value: [0, 0] as [number, number], keyframes: [] },
          scale: { value: [100, 100] as [number, number], keyframes: [] },
          rotation: { value: 0, keyframes: [] },
          opacity: { value: 100, keyframes: [] },
        },
      })),
    } satisfies CompIR;

    const detected = detectSpectrumLayers(mockComp);
    expect(detected.size).toBe(5);
    expect(detected.get('l-1')).toEqual({ index: 0, total: 5 });
    expect(formatTimecode(65.5, 30)).toBe('01:05:15');
  });

  it('computes AE drop shadow offsets, gaussian blur filters, and track matte resolution', () => {
    // 0 deg = straight up, 90 deg = right, 135 deg = bottom-right
    const up = computeDropShadowOffset(0, 10);
    expect(up.dx).toBeCloseTo(0, 5);
    expect(up.dy).toBeCloseTo(-10, 5);

    const br = computeDropShadowOffset(135, 10);
    expect(br.dx).toBeGreaterThan(7);
    expect(br.dy).toBeGreaterThan(7);

    expect(
      buildEffectFilter([
        { kind: 'gaussianBlur', name: 'Gaussian Blur', matchName: 'ADBE Gaussian Blur 2', enabled: true, blurriness: 20 },
        { kind: 'gaussianBlur', name: 'Disabled', matchName: 'ADBE Gaussian Blur 2', enabled: false, blurriness: 50 },
      ]),
    ).toBe('blur(9.00px)');
    expect(buildEffectFilter([])).toBe('none');

    const baseTransform = {
      anchorPoint: { value: [0, 0] as [number, number], keyframes: [] },
      position: { value: [0, 0] as [number, number], keyframes: [] },
      scale: { value: [100, 100] as [number, number], keyframes: [] },
      rotation: { value: 0, keyframes: [] },
      opacity: { value: 100, keyframes: [] },
    };
    const compWithMatte: CompIR = {
      id: 'c2',
      name: 'MatteComp',
      width: 1280,
      height: 720,
      duration: 5,
      frameRate: 30,
      bgColor: [0, 0, 0],
      layers: [
        {
          id: 'target-classic',
          index: 2,
          name: 'Target',
          kind: 'text',
          enabled: true,
          trackMatteType: 'alpha',
          inPoint: 0,
          outPoint: 5,
          transform: baseTransform,
        },
        {
          id: 'matte-above',
          index: 1,
          name: 'MatteShape',
          kind: 'shape',
          enabled: false,
          inPoint: 0,
          outPoint: 5,
          transform: baseTransform,
        },
      ],
    };
    const resolved = resolveMatteLayer(compWithMatte, 0, compWithMatte.layers[0]);
    expect(resolved?.id).toBe('matte-above');
  });

  it('computes synced video source timestamps for looping and non-looping video layers', () => {
    // Looping 4s clip starting at 1s, sampled at 7.5s -> (7.5 - 1) % 4 = 2.5s
    expect(computeVideoSourceTime(7.5, 1, 4, true)).toBeCloseTo(2.5, 5);
    // Non-looping 4s clip starting at 1s, sampled at 7.5s -> clamped to 4s
    expect(computeVideoSourceTime(7.5, 1, 4, false)).toBeCloseTo(4, 5);
    // Before startTime -> clamped to 0
    expect(computeVideoSourceTime(0.5, 2, 4, true)).toBe(0);
  });

  it('handles 150k-line text layers in estimateLayerBounds and caps drawLayerGeometry lines without stack overflow', () => {
    const hugeLinesText = 'line\n'.repeat(150_000);
    const textLayer: LayerIR = {
      id: 'huge-text',
      index: 1,
      name: 'HugeText',
      kind: 'text',
      enabled: true,
      inPoint: 0,
      outPoint: 5,
      textData: {
        text: hugeLinesText,
        fontSize: 40,
        fillColor: [1, 1, 1],
        justification: 'center',
      },
      transform: {
        anchorPoint: { value: [0, 0], keyframes: [] },
        position: { value: [640, 360], keyframes: [] },
        scale: { value: [100, 100], keyframes: [] },
        rotation: { value: 0, keyframes: [] },
        opacity: { value: 100, keyframes: [] },
      },
    };

    const bounds = estimateLayerBounds(textLayer, 0, baseCtx);
    expect(Number.isFinite(bounds.w)).toBe(true);
    expect(Number.isFinite(bounds.h)).toBe(true);
    // Capped at MAX_RENDER_TEXT_LINES = 200 lines -> 200 * 40 * 1.25 = 10000
    expect(bounds.h).toBe(200 * 40 * 1.25);

    const fillText = vi.fn();
    const mockCtx = {
      save: vi.fn(),
      restore: vi.fn(),
      translate: vi.fn(),
      rotate: vi.fn(),
      scale: vi.fn(),
      fillRect: vi.fn(),
      strokeRect: vi.fn(),
      fillText,
      strokeText: vi.fn(),
      fillStyle: '#000',
      strokeStyle: '#fff',
      lineWidth: 1,
      font: '40px sans-serif',
      textAlign: 'center',
      textBaseline: 'middle',
      globalAlpha: 1,
      globalCompositeOperation: 'source-over',
      filter: 'none',
    } as unknown as CanvasRenderingContext2D;

    const comp: CompIR = {
      id: 'c-huge-text',
      name: 'HugeTextComp',
      width: 1280,
      height: 720,
      duration: 5,
      frameRate: 30,
      bgColor: [0, 0, 0],
      layers: [textLayer],
    };

    expect(() => renderCompFrame(mockCtx, comp, 0, baseCtx, new Map(), () => {})).not.toThrow();
    expect(fillText).toHaveBeenCalledTimes(200);
  });
});
