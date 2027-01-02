import { describe, expect, it } from 'vitest';
import { computeLineDiff } from '../src/shared/diff.ts';

describe('computeLineDiff', () => {
  it('detects identical files with zero changes', () => {
    const src = 'var a = 1;\nvar b = 2;';
    const res = computeLineDiff(src, src);
    expect(res.added).toBe(0);
    expect(res.removed).toBe(0);
    expect(res.unchanged).toBe(2);
  });

  it('computes accurate additions, removals, and line numbers', () => {
    const oldSrc = ['var title = "OLD";', 'var fps = 30;', 'var dur = 5;'].join('\n');
    const newSrc = ['var title = "NEW";', 'var fps = 30;', 'var glow = true;', 'var dur = 5;'].join('\n');

    const res = computeLineDiff(oldSrc, newSrc);
    expect(res.added).toBe(2);
    expect(res.removed).toBe(1);
    expect(res.unchanged).toBe(2);

    const addedLines = res.lines.filter((l) => l.type === 'add').map((l) => l.text);
    const removedLines = res.lines.filter((l) => l.type === 'remove').map((l) => l.text);
    expect(addedLines).toEqual(['var title = "NEW";', 'var glow = true;']);
    expect(removedLines).toEqual(['var title = "OLD";']);
  });

  it('handles empty old/new inputs and pure mid-section inserts/deletes without DP allocation', () => {
    expect(computeLineDiff('', '')).toEqual({
      lines: [],
      added: 0,
      removed: 0,
      unchanged: 0,
    });

    const allAdded = computeLineDiff('', 'a\nb\nc');
    expect(allAdded.added).toBe(3);
    expect(allAdded.removed).toBe(0);
    expect(allAdded.unchanged).toBe(0);
    expect(allAdded.lines).toEqual([
      { type: 'add', newLine: 1, text: 'a' },
      { type: 'add', newLine: 2, text: 'b' },
      { type: 'add', newLine: 3, text: 'c' },
    ]);

    const allRemoved = computeLineDiff('a\nb\nc', '');
    expect(allRemoved.added).toBe(0);
    expect(allRemoved.removed).toBe(3);
    expect(allRemoved.unchanged).toBe(0);
    expect(allRemoved.lines).toEqual([
      { type: 'remove', oldLine: 1, text: 'a' },
      { type: 'remove', oldLine: 2, text: 'b' },
      { type: 'remove', oldLine: 3, text: 'c' },
    ]);

    // Pure insertion in the middle (m === 0, n === 2)
    const midInsert = computeLineDiff('head\ntail', 'head\nmid1\nmid2\ntail');
    expect(midInsert).toEqual({
      lines: [
        { type: 'equal', oldLine: 1, newLine: 1, text: 'head' },
        { type: 'add', newLine: 2, text: 'mid1' },
        { type: 'add', newLine: 3, text: 'mid2' },
        { type: 'equal', oldLine: 2, newLine: 4, text: 'tail' },
      ],
      added: 2,
      removed: 0,
      unchanged: 2,
    });
  });

  it('handles skewed 500k-vs-0 and 100k-vs-1 inputs without unbounded Int32Array[] allocation', () => {
    // 500k lines vs empty (m = 500_000, n = 0) -> short-circuits with zero DP allocation
    const hugeLines = Array.from({ length: 500_000 }, (_, i) => `line_${i}`).join('\n');
    const skewedEmpty = computeLineDiff(hugeLines, '');
    expect(skewedEmpty.removed).toBe(500_000);
    expect(skewedEmpty.added).toBe(0);
    expect(skewedEmpty.unchanged).toBe(0);
    expect(skewedEmpty.lines[0]).toEqual({ type: 'remove', oldLine: 1, text: 'line_0' });
    expect(skewedEmpty.lines[499_999]).toEqual({
      type: 'remove',
      oldLine: 500_000,
      text: 'line_499999',
    });

    // 100k lines vs 1 matching line ((100_000 + 1) * (1 + 1) = 200_002 <= 1_440_000) -> single flat Int32Array
    const hundredK = Array.from({ length: 100_000 }, (_, i) => `row_${i}`).join('\n');
    const skewedOne = computeLineDiff(hundredK, 'row_50000');
    expect(skewedOne.unchanged).toBe(1);
    expect(skewedOne.removed).toBe(99_999);
    expect(skewedOne.added).toBe(0);
    const equalLine = skewedOne.lines.find((l) => l.type === 'equal');
    expect(equalLine).toEqual({ type: 'equal', oldLine: 50_001, newLine: 1, text: 'row_50000' });

    // 800k lines vs 1 line ((800_000 + 1) * 2 = 1_600_002 > 1_440_000) -> triggers linear fallback
    const eightHundredK = Array.from({ length: 800_000 }, (_, i) => `k_${i}`).join('\n');
    const skewedFallback = computeLineDiff(eightHundredK, 'k_10');
    expect(skewedFallback.removed).toBe(800_000);
    expect(skewedFallback.added).toBe(1);
    expect(skewedFallback.unchanged).toBe(0);
  });

  it('triggers linear fallback when (m + 1) * (n + 1) exceeds 1_440_000 cells', () => {
    // m = 1200, n = 1200 -> m * n = 1_440_000, but (m + 1) * (n + 1) = 1_442_401 > 1_440_000
    const a = ['COMMON_START', ...Array.from({ length: 1200 }, (_, i) => (i === 600 ? 'SHARED_MID' : `old_${i}`)), 'COMMON_END'].join('\n');
    const b = ['COMMON_START', ...Array.from({ length: 1200 }, (_, i) => (i === 600 ? 'SHARED_MID' : `new_${i}`)), 'COMMON_END'].join('\n');

    const res = computeLineDiff(a, b);
    // Linear fallback does NOT run LCS on SHARED_MID, only keeps common prefix/suffix
    expect(res.unchanged).toBe(2);
    expect(res.removed).toBe(1200);
    expect(res.added).toBe(1200);
    expect(res.lines[0]).toEqual({ type: 'equal', oldLine: 1, newLine: 1, text: 'COMMON_START' });
    expect(res.lines[res.lines.length - 1]).toEqual({
      type: 'equal',
      oldLine: 1202,
      newLine: 1202,
      text: 'COMMON_END',
    });
  });
});
