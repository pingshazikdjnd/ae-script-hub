import type { VfxBlendHint } from './types.ts';

export const VFX_MAX_DURATION_SEC = 20;
export const VFX_MAX_BYTES = 15 * 1024 * 1024; // 15 MB
export const VFX_MAX_POSTER_BYTES = 600 * 1024; // 600 KB
export const VFX_MAX_TAGS = 10;

export const VFX_PRESET_TAGS = [
  '粒子星光',
  '花瓣/落樱',
  '雪花/雨滴',
  '光斑/漏光',
  '烟雾/薄雾',
  '水墨转场',
  '光效转场',
  '胶片颗粒',
  '故障/Glitch',
  '漂浮尘埃',
  '抒情慢歌',
  '古风',
  '日系清新',
  '燃向/赛博',
  '三禧丸子',
] as const;

export const VFX_BLEND_META: Record<
  VfxBlendHint,
  { label: string; shortLabel: string; aeTip: string; badgeClass: string }
> = {
  screen_add: {
    label: '黑底叠加 (Screen / Add)',
    shortLabel: '黑底 Screen/Add',
    aeTip: '拖入 AE 时间轴后，将图层混合模式改为「滤色 (Screen)」或「相加 (Add)」即可自动去黑底。',
    badgeClass: 'bg-amber-500/15 border-amber-500/35 text-amber-200',
  },
  luma_matte: {
    label: '黑白遮罩 (Luma Matte)',
    shortLabel: 'Luma 遮罩',
    aeTip: '放在目标图层正上方，给下方图层开启「亮度遮罩 (Luma Matte)」即可实现转场揭示。',
    badgeClass: 'bg-violet-500/15 border-violet-500/35 text-violet-200',
  },
  alpha: {
    label: '带透明通道 (Alpha)',
    shortLabel: '透明 Alpha',
    aeTip: '素材自带透明背景，直接拖入 AE 时间轴叠加即可，无需改混合模式。',
    badgeClass: 'bg-emerald-500/15 border-emerald-500/35 text-emerald-200',
  },
  normal: {
    label: '常规氛围底图 / 素材',
    shortLabel: '常规素材',
    aeTip: '直接拖入 AE 时间轴作为背景或画面元素使用，可配合不透明度与模糊调整氛围。',
    badgeClass: 'bg-sky-500/15 border-sky-500/35 text-sky-200',
  },
};

export function normalizeVfxTags(input: string | string[]): string[] {
  const rawList = Array.isArray(input)
    ? input
    : String(input || '').split(/[,，\n#]+/);
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of rawList) {
    const cleaned = item.trim().replace(/\s+/g, ' ').slice(0, 24);
    if (!cleaned) continue;
    const key = cleaned.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(cleaned);
    if (out.length >= VFX_MAX_TAGS) break;
  }
  return out;
}

export function validateVfxUploadMeta(meta: {
  filename: string;
  byteSize: number;
  durationSec: number;
}): { ok: boolean; error?: string } {
  const baseName = (meta.filename || '').trim().split(/[\\/]/).pop() || '';
  const extMatch = baseName.match(/\.(mp4|webm|mov|m4v)$/i);
  const stem = extMatch ? baseName.slice(0, -extMatch[0].length).replace(/^\.+/, '').trim() : '';
  if (!extMatch || !stem || stem.replace(/\./g, '').length === 0) {
    return { ok: false, error: '仅支持 .mp4 / .webm / .mov / .m4v 格式的特效短片' };
  }
  if (!Number.isFinite(meta.byteSize) || meta.byteSize <= 0) {
    return { ok: false, error: '视频文件为空' };
  }
  if (meta.byteSize > VFX_MAX_BYTES) {
    return {
      ok: false,
      error: `单个特效短片不能超过 ${Math.round(VFX_MAX_BYTES / (1024 * 1024))} MB（当前 ${(meta.byteSize / (1024 * 1024)).toFixed(1)} MB）`,
    };
  }
  if (!Number.isFinite(meta.durationSec) || meta.durationSec <= 0.1) {
    return { ok: false, error: '无法识别有效的视频时长，请确认文件未损坏' };
  }
  // Allow tiny 0.5s container rounding tolerance for 20.0s clips
  if (meta.durationSec > VFX_MAX_DURATION_SEC + 0.5) {
    return {
      ok: false,
      error: `特效短片时长不能超过 ${VFX_MAX_DURATION_SEC} 秒（当前 ${meta.durationSec.toFixed(1)} 秒），请裁剪后再上传`,
    };
  }
  return { ok: true };
}

export type HttpRangeParseResult =
  | { status: 'none' }
  | { status: 'range'; start: number; end: number }
  | { status: 'unsatisfiable' };

/**
 * Parse HTTP `Range` header per RFC 9110 §14.2:
 * - Missing/empty header, unsupported units (not `bytes=`), multi-range headers (`bytes=0-10, 20-30`),
 *   or syntactically invalid specs are ignored (`status: 'none'`) so callers fall back to `200 OK`.
 * - A syntactically valid single `bytes=` range that cannot be satisfied against `totalSize`
 *   returns `status: 'unsatisfiable'` (`416 Range Not Satisfiable`).
 */
export function parseHttpRangeHeader(
  rangeHeader: string | null | undefined,
  totalSize: number,
): HttpRangeParseResult {
  if (!rangeHeader) return { status: 'none' };
  const trimmed = rangeHeader.trim();
  if (!trimmed) return { status: 'none' };
  if (!/^bytes=/i.test(trimmed) || trimmed.includes(',')) {
    return { status: 'none' };
  }
  const m = trimmed.match(/^bytes=(\d*)-(\d*)$/i);
  if (!m) return { status: 'none' };
  const [, rawStart, rawEnd] = m;
  if (!rawStart && !rawEnd) return { status: 'none' };
  if (!Number.isFinite(totalSize) || totalSize <= 0) {
    return { status: 'unsatisfiable' };
  }

  let start: number;
  let end: number;
  if (!rawStart && rawEnd) {
    const suffixLen = Number(rawEnd);
    if (!Number.isFinite(suffixLen) || suffixLen <= 0) {
      return { status: 'unsatisfiable' };
    }
    start = Math.max(0, totalSize - suffixLen);
    end = totalSize - 1;
  } else {
    start = Number(rawStart);
    end = rawEnd ? Number(rawEnd) : totalSize - 1;
  }

  if (
    !Number.isFinite(start) ||
    !Number.isFinite(end) ||
    start < 0 ||
    start >= totalSize ||
    end < start
  ) {
    return { status: 'unsatisfiable' };
  }
  return { status: 'range', start, end: Math.min(totalSize - 1, end) };
}

/**
 * Parse single HTTP `Range: bytes=start-end` header against total byte length.
 */
export function parseByteRange(
  rangeHeader: string | null,
  totalSize: number,
): { start: number; end: number } | null {
  const parsed = parseHttpRangeHeader(rangeHeader, totalSize);
  return parsed.status === 'range' ? { start: parsed.start, end: parsed.end } : null;
}
