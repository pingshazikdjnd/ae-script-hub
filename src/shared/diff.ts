import type { DiffLine, DiffResult } from './types.ts';

/**
 * Compute line-by-line diff between two text snapshots using LCS with bounded memory.
 * Pure function safe for both Worker and Browser environments.
 */
export function computeLineDiff(oldText: string, newText: string): DiffResult {
  const a = oldText.length === 0 ? [] : oldText.replace(/\r\n/g, '\n').split('\n');
  const b = newText.length === 0 ? [] : newText.replace(/\r\n/g, '\n').split('\n');

  // Trim common prefix and suffix to keep DP small even on large AE scripts
  let prefix = 0;
  const minLen = Math.min(a.length, b.length);
  while (prefix < minLen && a[prefix] === b[prefix]) {
    prefix++;
  }

  let suffix = 0;
  while (
    suffix < a.length - prefix &&
    suffix < b.length - prefix &&
    a[a.length - 1 - suffix] === b[b.length - 1 - suffix]
  ) {
    suffix++;
  }

  const lines: DiffLine[] = [];
  for (let i = 0; i < prefix; i++) {
    lines.push({ type: 'equal', oldLine: i + 1, newLine: i + 1, text: a[i] });
  }

  const midA = a.slice(prefix, a.length - suffix);
  const midB = b.slice(prefix, b.length - suffix);
  const m = midA.length;
  const n = midB.length;

  // Short-circuit empty middle or huge (> 1200 x 1200 cells) mid-sections to avoid unbounded DP allocation
  if (m === 0 || n === 0 || (m + 1) * (n + 1) > 1_440_000) {
    for (let i = 0; i < m; i++) {
      lines.push({ type: 'remove', oldLine: prefix + i + 1, text: midA[i] });
    }
    for (let j = 0; j < n; j++) {
      lines.push({ type: 'add', newLine: prefix + j + 1, text: midB[j] });
    }
  } else {
    const cols = n + 1;
    const dp = new Int32Array((m + 1) * cols);
    for (let i = m - 1; i >= 0; i--) {
      const rowOffset = i * cols;
      const nextRowOffset = (i + 1) * cols;
      for (let j = n - 1; j >= 0; j--) {
        if (midA[i] === midB[j]) {
          dp[rowOffset + j] = dp[nextRowOffset + j + 1] + 1;
        } else {
          const down = dp[nextRowOffset + j];
          const right = dp[rowOffset + j + 1];
          dp[rowOffset + j] = down >= right ? down : right;
        }
      }
    }

    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (midA[i] === midB[j]) {
        lines.push({
          type: 'equal',
          oldLine: prefix + i + 1,
          newLine: prefix + j + 1,
          text: midA[i],
        });
        i++;
        j++;
      } else if (dp[(i + 1) * cols + j] >= dp[i * cols + j + 1]) {
        lines.push({ type: 'remove', oldLine: prefix + i + 1, text: midA[i] });
        i++;
      } else {
        lines.push({ type: 'add', newLine: prefix + j + 1, text: midB[j] });
        j++;
      }
    }
    while (i < m) {
      lines.push({ type: 'remove', oldLine: prefix + i + 1, text: midA[i] });
      i++;
    }
    while (j < n) {
      lines.push({ type: 'add', newLine: prefix + j + 1, text: midB[j] });
      j++;
    }
  }

  for (let k = 0; k < suffix; k++) {
    const oldIdx = a.length - suffix + k;
    const newIdx = b.length - suffix + k;
    lines.push({ type: 'equal', oldLine: oldIdx + 1, newLine: newIdx + 1, text: a[oldIdx] });
  }

  let added = 0;
  let removed = 0;
  let unchanged = 0;
  for (const line of lines) {
    if (line.type === 'add') added++;
    else if (line.type === 'remove') removed++;
    else unchanged++;
  }

  return { lines, added, removed, unchanged };
}
