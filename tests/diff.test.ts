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
});
