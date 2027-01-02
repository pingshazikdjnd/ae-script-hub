import { describe, expect, it } from 'vitest';
import {
  normalizeVfxTags,
  parseByteRange,
  parseHttpRangeHeader,
  validateVfxUploadMeta,
  VFX_MAX_BYTES,
  VFX_MAX_DURATION_SEC,
} from '../src/shared/vfx-utils.ts';

describe('vfx-utils (tags, duration/size guard, HTTP Range parser)', () => {
  it('normalizes, deduplicates, and caps manual tags cleanly', () => {
    expect(normalizeVfxTags('粒子星光，花瓣/落樱, #三禧丸子, 粒子星光')).toEqual([
      '粒子星光',
      '花瓣/落樱',
      '三禧丸子',
    ]);
    const many = Array.from({ length: 15 }, (_, i) => `tag${i}`);
    expect(normalizeVfxTags(many)).toHaveLength(10);
  });

  it('enforces <= 20s duration, <= 15MB size, and video extensions', () => {
    expect(
      validateVfxUploadMeta({ filename: 'stars.mp4', byteSize: 4 * 1024 * 1024, durationSec: 12.5 }).ok,
    ).toBe(true);

    const tooLong = validateVfxUploadMeta({
      filename: 'long.mp4',
      byteSize: 2 * 1024 * 1024,
      durationSec: VFX_MAX_DURATION_SEC + 5,
    });
    expect(tooLong.ok).toBe(false);
    expect(tooLong.error).toContain('20 秒');

    const tooBig = validateVfxUploadMeta({
      filename: 'huge.webm',
      byteSize: VFX_MAX_BYTES + 1024,
      durationSec: 8,
    });
    expect(tooBig.ok).toBe(false);

    const badExt = validateVfxUploadMeta({
      filename: 'malware.exe',
      byteSize: 1024,
      durationSec: 5,
    });
    expect(badExt.ok).toBe(false);

    // Multi-dot and single-char stems are allowed, while dot-only filenames are rejected
    expect(
      validateVfxUploadMeta({ filename: 'clip.v1.mp4', byteSize: 2048, durationSec: 3 }).ok,
    ).toBe(true);
    expect(
      validateVfxUploadMeta({ filename: 'v.mp4', byteSize: 2048, durationSec: 3 }).ok,
    ).toBe(true);
    for (const dotOnly of ['.mp4', '..mp4', '.webm', 'folder/.mp4', 'C:\\fakepath\\.mov', ' .mp4 ']) {
      expect(
        validateVfxUploadMeta({ filename: dotOnly, byteSize: 2048, durationSec: 3 }).ok,
        `expected ${dotOnly} to be rejected`,
      ).toBe(false);
    }
  });

  it('parses HTTP Range headers accurately for R2 video streaming', () => {
    expect(parseByteRange('bytes=0-999', 5000)).toEqual({ start: 0, end: 999 });
    expect(parseByteRange('bytes=4000-', 5000)).toEqual({ start: 4000, end: 4999 });
    expect(parseByteRange('bytes=-500', 5000)).toEqual({ start: 4500, end: 4999 });
    expect(parseByteRange('bytes=6000-7000', 5000)).toBeNull();
    expect(parseByteRange('invalid', 5000)).toBeNull();
  });

  it('distinguishes ignored vs satisfiable vs unsatisfiable Range headers per RFC 9110 §14.2', () => {
    // Missing, empty, unsupported unit, multi-range, or malformed specs -> 'none' (serve 200 OK)
    expect(parseHttpRangeHeader(null, 5000)).toEqual({ status: 'none' });
    expect(parseHttpRangeHeader('', 5000)).toEqual({ status: 'none' });
    expect(parseHttpRangeHeader('   ', 5000)).toEqual({ status: 'none' });
    expect(parseHttpRangeHeader('items=0-5', 5000)).toEqual({ status: 'none' });
    expect(parseHttpRangeHeader('bytes=0-10, 20-30', 5000)).toEqual({ status: 'none' });
    expect(parseHttpRangeHeader('bytes=abc-def', 5000)).toEqual({ status: 'none' });
    expect(parseHttpRangeHeader('bytes=-', 5000)).toEqual({ status: 'none' });
    expect(parseHttpRangeHeader('invalid-range', 5000)).toEqual({ status: 'none' });

    // Valid single byte ranges -> 'range'
    expect(parseHttpRangeHeader('bytes=0-999', 5000)).toEqual({ status: 'range', start: 0, end: 999 });
    expect(parseHttpRangeHeader('bytes=4000-', 5000)).toEqual({ status: 'range', start: 4000, end: 4999 });
    expect(parseHttpRangeHeader('bytes=-500', 5000)).toEqual({ status: 'range', start: 4500, end: 4999 });
    expect(parseHttpRangeHeader('bytes=0-99999', 5000)).toEqual({ status: 'range', start: 0, end: 4999 });

    // Syntactically valid single bytes= ranges that cannot be satisfied -> 'unsatisfiable' (416)
    expect(parseHttpRangeHeader('bytes=6000-7000', 5000)).toEqual({ status: 'unsatisfiable' });
    expect(parseHttpRangeHeader('bytes=5000-', 5000)).toEqual({ status: 'unsatisfiable' });
    expect(parseHttpRangeHeader('bytes=100-50', 5000)).toEqual({ status: 'unsatisfiable' });
    expect(parseHttpRangeHeader('bytes=-0', 5000)).toEqual({ status: 'unsatisfiable' });
    expect(parseHttpRangeHeader('bytes=0-10', 0)).toEqual({ status: 'unsatisfiable' });
  });
});
