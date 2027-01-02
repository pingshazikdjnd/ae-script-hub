import { Hono } from 'hono';
import type { VfxBlendHint } from '../../shared/types.ts';
import {
  normalizeVfxTags,
  parseHttpRangeHeader,
  validateVfxUploadMeta,
  VFX_MAX_POSTER_BYTES,
} from '../../shared/vfx-utils.ts';
import {
  deleteVfxClipAndFiles,
  ensureSchema,
  sanitizeFilename,
  vfxRowToRecord,
  type Bindings,
  type DbVfxClipRow,
} from '../db.ts';
import {
  checkRateLimit,
  constantTimeEqual,
  generateManageToken,
  getClientIp,
  InvalidContentLengthError,
  PayloadTooLargeError,
  readMultipartFormDataWithLimit,
  resolveExpectedTurnstileHostnames,
  sha256Hex,
  validateContentLengthHeader,
  verifyTurnstileToken,
} from '../security.ts';

const VFX_MAX_BODY_BYTES = 17 * 1024 * 1024;
const VALID_BLEND_HINTS = new Set<VfxBlendHint>(['screen_add', 'luma_matte', 'alpha', 'normal']);
const ALLOWED_POSTER_MIMES = new Set(['image/jpeg', 'image/png', 'image/webp']);
const ALLOWED_VIDEO_MIMES = new Set(['video/mp4', 'video/webm', 'video/quicktime']);
const MP4_MOV_ATOM_TYPES = new Set(['ftyp', 'wide', 'free', 'moov', 'mdat']);

function getSafeVideoMime(raw: string | null | undefined): string {
  const normalized = (raw || '').split(';')[0].trim().toLowerCase();
  return ALLOWED_VIDEO_MIMES.has(normalized) ? normalized : 'video/mp4';
}

const EBML_HEADER_ID = 0x1a45dfa3;
const EBML_DOCTYPE_ID = 0x4282;
const EBML_MAX_CHILD_ELEMENTS = 64;

function readEbmlVintId(bytes: Uint8Array, offset: number): { id: number; length: number } | null {
  if (offset >= bytes.length) return null;
  const first = bytes[offset];
  if (first === 0) return null;
  let length = 1;
  let mask = 0x80;
  while (length <= 4 && (first & mask) === 0) {
    mask >>= 1;
    length++;
  }
  if (length > 4 || offset + length > bytes.length) return null;
  let id = 0;
  const firstData = first & (mask - 1);
  let allOnes = firstData === mask - 1;
  let allZeros = firstData === 0;
  for (let i = 0; i < length; i++) {
    const b = bytes[offset + i];
    id = id * 256 + b;
    if (i > 0) {
      if (b !== 0xff) allOnes = false;
      if (b !== 0x00) allZeros = false;
    }
  }
  if (allOnes || allZeros) return null;
  return { id, length };
}

function readEbmlVintSize(bytes: Uint8Array, offset: number): { size: number; length: number } | null {
  if (offset >= bytes.length) return null;
  const first = bytes[offset];
  if (first === 0) return null;
  let length = 1;
  let mask = 0x80;
  while (length <= 8 && (first & mask) === 0) {
    mask >>= 1;
    length++;
  }
  if (length > 8 || offset + length > bytes.length) return null;
  const firstData = first & (mask - 1);
  let size = firstData;
  let allOnes = firstData === mask - 1;
  for (let i = 1; i < length; i++) {
    const b = bytes[offset + i];
    if (b !== 0xff) allOnes = false;
    size = size * 256 + b;
    if (!Number.isSafeInteger(size)) return null;
  }
  if (allOnes) return null;
  return { size, length };
}

function isWebmDocType(docBytes: Uint8Array): boolean {
  let end = docBytes.length;
  while (end > 0 && docBytes[end - 1] === 0x00) {
    end--;
  }
  return (
    end === 4 &&
    docBytes[0] === 0x77 &&
    docBytes[1] === 0x65 &&
    docBytes[2] === 0x62 &&
    docBytes[3] === 0x6d
  );
}

function parseWebmEbmlHeaderSync(bytes: Uint8Array, fileByteSize: number): boolean {
  const limit = Math.min(bytes.byteLength, fileByteSize);
  if (limit < 12) return false;
  const rootId = readEbmlVintId(bytes, 0);
  if (!rootId || rootId.id !== EBML_HEADER_ID) return false;
  const rootSize = readEbmlVintSize(bytes, rootId.length);
  if (!rootSize || rootSize.size <= 0) return false;

  const headerStart = rootId.length + rootSize.length;
  const headerEnd = headerStart + rootSize.size;
  if (headerEnd > fileByteSize || headerEnd > bytes.byteLength) return false;

  let pos = headerStart;
  for (let elemCount = 0; pos < headerEnd && elemCount < EBML_MAX_CHILD_ELEMENTS; elemCount++) {
    const idVint = readEbmlVintId(bytes, pos);
    if (!idVint) return false;
    const sizeVint = readEbmlVintSize(bytes, pos + idVint.length);
    if (!sizeVint) return false;
    const payloadStart = pos + idVint.length + sizeVint.length;
    const payloadEnd = payloadStart + sizeVint.size;
    if (payloadEnd > headerEnd) return false;
    if (idVint.id === EBML_DOCTYPE_ID) {
      if (sizeVint.size < 4 || sizeVint.size > 16) return false;
      return isWebmDocType(bytes.subarray(payloadStart, payloadEnd));
    }
    pos = payloadEnd;
  }
  return false;
}

async function parseWebmEbmlHeaderAsync(
  readSlice: (start: number, end: number) => Promise<Uint8Array>,
  fileByteSize: number,
): Promise<boolean> {
  if (fileByteSize < 12) return false;
  const rootHead = await readSlice(0, Math.min(16, fileByteSize));
  const rootId = readEbmlVintId(rootHead, 0);
  if (!rootId || rootId.id !== EBML_HEADER_ID) return false;
  const rootSize = readEbmlVintSize(rootHead, rootId.length);
  if (!rootSize || rootSize.size <= 0) return false;

  const headerStart = rootId.length + rootSize.length;
  const headerEnd = headerStart + rootSize.size;
  if (headerEnd > fileByteSize) return false;

  let pos = headerStart;
  for (let elemCount = 0; pos < headerEnd && elemCount < EBML_MAX_CHILD_ELEMENTS; elemCount++) {
    const chunk = await readSlice(pos, Math.min(pos + 16, headerEnd));
    const idVint = readEbmlVintId(chunk, 0);
    if (!idVint) return false;
    const sizeVint = readEbmlVintSize(chunk, idVint.length);
    if (!sizeVint) return false;
    const payloadStart = pos + idVint.length + sizeVint.length;
    const payloadEnd = payloadStart + sizeVint.size;
    if (payloadEnd > headerEnd) return false;
    if (idVint.id === EBML_DOCTYPE_ID) {
      if (sizeVint.size < 4 || sizeVint.size > 16) return false;
      const docBytes = await readSlice(payloadStart, payloadEnd);
      return isWebmDocType(docBytes);
    }
    pos = payloadEnd;
  }
  return false;
}

function detectVideoContainer(
  bytes: Uint8Array,
  fileByteSize: number,
): 'mp4_mov' | 'webm' | null {
  if (
    bytes.length >= 4 &&
    bytes[0] === 0x1a &&
    bytes[1] === 0x45 &&
    bytes[2] === 0xdf &&
    bytes[3] === 0xa3
  ) {
    return parseWebmEbmlHeaderSync(bytes, fileByteSize) ? 'webm' : null;
  }
  if (bytes.length >= 8 && fileByteSize >= 8) {
    const atomSize =
      ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0;
    const atomType = String.fromCharCode(bytes[4], bytes[5], bytes[6], bytes[7]);
    if (!MP4_MOV_ATOM_TYPES.has(atomType)) {
      return null;
    }

    let boxSize: number;
    let headerSize: number;
    if (atomSize === 1) {
      if (bytes.byteLength < 16 || fileByteSize < 16) return null;
      const hi = ((bytes[8] << 24) | (bytes[9] << 16) | (bytes[10] << 8) | bytes[11]) >>> 0;
      const lo = ((bytes[12] << 24) | (bytes[13] << 16) | (bytes[14] << 8) | bytes[15]) >>> 0;
      const extendedSize = hi * 4294967296 + lo;
      if (!Number.isSafeInteger(extendedSize) || extendedSize < 16 || extendedSize > fileByteSize) {
        return null;
      }
      boxSize = extendedSize;
      headerSize = 16;
    } else if (atomSize >= 8 && atomSize <= fileByteSize) {
      boxSize = atomSize;
      headerSize = 8;
    } else {
      return null;
    }

    if (atomType === 'ftyp') {
      if (boxSize < headerSize + 8 || bytes.byteLength < headerSize + 8) {
        return null;
      }
      for (let i = 0; i < 4; i++) {
        const b = bytes[headerSize + i];
        if (b < 0x20 || b > 0x7e) {
          return null;
        }
      }
    }
    return 'mp4_mov';
  }
  return null;
}

async function detectVideoContainerFromBlob(
  video: Pick<Blob, 'size' | 'slice' | 'arrayBuffer'>,
): Promise<'mp4_mov' | 'webm' | null> {
  const fileByteSize = video.size;
  if (!Number.isFinite(fileByteSize) || fileByteSize < 8) return null;

  let fullFallback: Uint8Array | null = null;
  const readSlice = async (start: number, end: number): Promise<Uint8Array> => {
    const clampedStart = Math.max(0, Math.min(fileByteSize, start));
    const clampedEnd = Math.max(clampedStart, Math.min(fileByteSize, end));
    if (clampedEnd <= clampedStart) return new Uint8Array(0);
    if (typeof video.slice === 'function') {
      return new Uint8Array(await video.slice(clampedStart, clampedEnd).arrayBuffer());
    }
    if (!fullFallback) {
      fullFallback = new Uint8Array(await video.arrayBuffer());
    }
    return fullFallback.subarray(clampedStart, clampedEnd);
  };

  const headSlice = await readSlice(0, Math.min(64, fileByteSize));
  if (
    headSlice.length >= 4 &&
    headSlice[0] === 0x1a &&
    headSlice[1] === 0x45 &&
    headSlice[2] === 0xdf &&
    headSlice[3] === 0xa3
  ) {
    const cachedReadSlice = async (start: number, end: number): Promise<Uint8Array> => {
      if (end <= headSlice.byteLength) {
        return headSlice.subarray(start, end);
      }
      return readSlice(start, end);
    };
    return (await parseWebmEbmlHeaderAsync(cachedReadSlice, fileByteSize)) ? 'webm' : null;
  }

  return detectVideoContainer(headSlice, fileByteSize);
}

function detectPosterMime(bytes: Uint8Array): 'image/jpeg' | 'image/png' | 'image/webp' | null {
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return 'image/jpeg';
  }
  if (
    bytes.length >= 4 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  ) {
    return 'image/png';
  }
  if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x46 &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return 'image/webp';
  }
  return null;
}

function isUploadedFile(entry: unknown): entry is File {
  return (
    typeof entry === 'object' &&
    entry !== null &&
    'arrayBuffer' in entry &&
    'name' in entry &&
    'size' in entry
  );
}

function resolveVideoMime(filename: string, container: 'mp4_mov' | 'webm'): string {
  if (container === 'webm') return 'video/webm';
  if (/\.mov$/i.test(filename)) return 'video/quicktime';
  return 'video/mp4';
}

export const vfxRoutes = new Hono<{ Bindings: Bindings }>();

vfxRoutes.get('/', async (c) => {
  await ensureSchema(c.env.DB);
  const { results } = await c.env.DB.prepare(
    `SELECT * FROM vfx_clips WHERE status = 'published' ORDER BY created_at DESC LIMIT 120`,
  ).all<DbVfxClipRow>();

  const clips = (results ?? []).map(vfxRowToRecord);
  const tagCounts = new Map<string, number>();
  for (const clip of clips) {
    for (const t of clip.tags) {
      tagCounts.set(t, (tagCounts.get(t) ?? 0) + 1);
    }
  }
  const allTags = Array.from(tagCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .map(([tag, count]) => ({ tag, count }));

  return c.json({ clips, allTags });
});

vfxRoutes.post('/', async (c) => {
  if (c.env.PUBLIC_UPLOAD_ENABLED === 'false') {
    return c.json({ error: '当前已暂停公开投稿' }, 403);
  }

  try {
    validateContentLengthHeader(c.req.raw, VFX_MAX_BODY_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return c.json({ error: '请求体过大，特效短片上传上限为 17MB' }, 413);
    }
    if (err instanceof InvalidContentLengthError) {
      return c.json({ error: 'Content-Length 请求头格式不合法' }, 400);
    }
    throw err;
  }

  if (c.env.TURNSTILE_SITE_KEY?.trim() && !c.env.TURNSTILE_SECRET_KEY?.trim()) {
    return c.json({ error: '服务器人机验证配置不完整（缺少 TURNSTILE_SECRET_KEY），已暂停公开投稿。' }, 503);
  }

  await ensureSchema(c.env.DB);
  const ip = getClientIp(c.req.raw);
  const rl = await checkRateLimit(c.env.DB, ip, 'vfx_upload', 6, 600);
  if (!rl.allowed) {
    return c.json(
      { error: `特效短片上传过于频繁（每 10 分钟最多 6 次），请 ${rl.retryAfterSec} 秒后再试。` },
      429,
      { 'Retry-After': String(rl.retryAfterSec) },
    );
  }

  let form: FormData;
  try {
    form = await readMultipartFormDataWithLimit(c.req.raw, VFX_MAX_BODY_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return c.json({ error: '请求体过大，特效短片上传上限为 17MB' }, 413);
    }
    if (err instanceof InvalidContentLengthError) {
      return c.json({ error: 'Content-Length 请求头格式不合法' }, 400);
    }
    return c.json({ error: '请求必须是 multipart/form-data 格式' }, 400);
  }

  const turnstileToken = String(form.get('turnstileToken') || '');
  const tsCheck = await verifyTurnstileToken(c.env.TURNSTILE_SECRET_KEY, turnstileToken, ip, {
    siteKey: c.env.TURNSTILE_SITE_KEY,
    ...resolveExpectedTurnstileHostnames(c.req.url, c.env.TURNSTILE_ALLOWED_HOSTNAMES),
  });
  if (!tsCheck.ok) {
    return c.json({ error: tsCheck.error || '人机验证失败' }, 400);
  }

  const videoEntry: unknown = form.get('video');
  if (!isUploadedFile(videoEntry)) {
    return c.json({ error: '缺少视频文件字段 (video)' }, 400);
  }

  const title = String(form.get('title') || '').trim().slice(0, 100);
  const description = String(form.get('description') || '').trim().slice(0, 400);
  const author = String(form.get('author') || '').trim().slice(0, 60) || 'Anonymous';
  const durationSec = Number(form.get('durationSec') || 0);
  const width = Math.max(64, Math.min(4096, Math.round(Number(form.get('width') || 1920)) || 1920));
  const height = Math.max(64, Math.min(4096, Math.round(Number(form.get('height') || 1080)) || 1080));
  const rawBlend = String(form.get('blendHint') || 'screen_add') as VfxBlendHint;
  const blendHint: VfxBlendHint = VALID_BLEND_HINTS.has(rawBlend) ? rawBlend : 'screen_add';
  const tags = normalizeVfxTags(String(form.get('tags') || ''));

  if (!title) {
    return c.json({ error: '请填写特效短片名称' }, 400);
  }
  if (tags.length === 0) {
    return c.json({ error: '请至少添加 1 个分类标签，方便大家按标签筛选' }, 400);
  }

  const check = validateVfxUploadMeta({
    filename: videoEntry.name,
    byteSize: videoEntry.size,
    durationSec,
  });
  if (!check.ok) {
    return c.json({ error: check.error }, 400);
  }

  let posterBytes: Uint8Array | null = null;
  let posterContentType: 'image/jpeg' | 'image/png' | 'image/webp' | null = null;
  const posterEntry: unknown = form.get('poster');
  if (isUploadedFile(posterEntry) && posterEntry.size > 0) {
    if (posterEntry.size > VFX_MAX_POSTER_BYTES) {
      return c.json(
        { error: `封面图不能超过 ${Math.round(VFX_MAX_POSTER_BYTES / 1024)} KB` },
        400,
      );
    }
    const rawPosterMime = (posterEntry.type || '').split(';')[0].trim().toLowerCase();
    const declaredPosterMime = rawPosterMime === 'image/jpg' ? 'image/jpeg' : rawPosterMime;
    if (declaredPosterMime && !ALLOWED_POSTER_MIMES.has(declaredPosterMime)) {
      return c.json({ error: '封面图仅支持 JPEG / PNG / WebP 格式' }, 400);
    }
    posterBytes = new Uint8Array(await posterEntry.arrayBuffer());
    const detectedPosterMime = detectPosterMime(posterBytes);
    if (!detectedPosterMime || (declaredPosterMime && declaredPosterMime !== detectedPosterMime)) {
      return c.json({ error: '封面图文件头校验失败，请上传有效的 JPEG / PNG / WebP 图片' }, 400);
    }
    posterContentType = detectedPosterMime;
  }

  const id = crypto.randomUUID();
  const safeName = sanitizeFilename(videoEntry.name, false);

  const detectedContainer = await detectVideoContainerFromBlob(videoEntry);
  const expectsWebm = /\.webm$/i.test(safeName) || /\.webm$/i.test(videoEntry.name.trim());
  if (!detectedContainer || (expectsWebm ? detectedContainer !== 'webm' : detectedContainer !== 'mp4_mov')) {
    return c.json({ error: '视频文件头魔数校验失败，请上传有效的 MP4 / MOV / WebM 视频文件' }, 400);
  }

  const mimeType = resolveVideoMime(safeName, detectedContainer);
  const videoR2Key = `vfx/${id}/${safeName}`;
  const videoByteSize = videoEntry.size;

  const manageToken = generateManageToken();
  const manageTokenHash = await sha256Hex(manageToken);
  const now = new Date().toISOString();

  const writtenKeys: string[] = [];
  let posterR2Key: string | null = null;
  let dbAttempted = false;
  try {
    const putVideoOptions: R2PutOptions = {
      httpMetadata: { contentType: mimeType },
      customMetadata: { vfxId: id, filename: safeName },
    };
    await c.env.SCRIPTS_BUCKET.put(videoR2Key, videoEntry, putVideoOptions);
    writtenKeys.push(videoR2Key);

    if (posterBytes && posterContentType) {
      posterR2Key = `vfx/${id}/poster.jpg`;
      await c.env.SCRIPTS_BUCKET.put(posterR2Key, posterBytes, {
        httpMetadata: { contentType: posterContentType },
        customMetadata: { vfxId: id, role: 'poster' },
      });
      writtenKeys.push(posterR2Key);
    }

    dbAttempted = true;
    await c.env.DB.prepare(
      `INSERT INTO vfx_clips (
        id, title, description, author, filename, mime_type, r2_key, poster_r2_key,
        byte_size, duration_sec, width, height, blend_hint, tags_json, status,
        manage_token_hash, downloads_count, likes_count, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'published', ?, 0, 0, ?, ?)`,
    )
      .bind(
        id,
        title,
        description,
        author,
        safeName,
        mimeType,
        videoR2Key,
        posterR2Key,
        videoByteSize,
        Math.round(durationSec * 100) / 100,
        width,
        height,
        blendHint,
        JSON.stringify(tags),
        manageTokenHash,
        now,
        now,
      )
      .run();
  } catch (err) {
    let canCleanupR2 = true;
    if (dbAttempted) {
      try {
        const delRes = await c.env.DB.prepare('DELETE FROM vfx_clips WHERE id = ?').bind(id).run();
        if ((delRes as { success?: unknown } | null | undefined)?.success === false) {
          canCleanupR2 = false;
        }
      } catch {
        canCleanupR2 = false;
      }
    }
    if (canCleanupR2) {
      await Promise.all(writtenKeys.map((k) => c.env.SCRIPTS_BUCKET.delete(k).catch(() => {})));
    }
    throw err;
  }

  const clip = vfxRowToRecord({
    id,
    title,
    description,
    author,
    filename: safeName,
    mime_type: mimeType,
    r2_key: videoR2Key,
    poster_r2_key: posterR2Key,
    byte_size: videoByteSize,
    duration_sec: Math.round(durationSec * 100) / 100,
    width,
    height,
    blend_hint: blendHint,
    tags_json: JSON.stringify(tags),
    status: 'published',
    manage_token_hash: manageTokenHash,
    downloads_count: 0,
    likes_count: 0,
    created_at: now,
    updated_at: now,
  });

  return c.json({ clip, manageToken }, 201);
});

vfxRoutes.get('/:id/video', async (c) => {
  const id = c.req.param('id');
  await ensureSchema(c.env.DB);
  const row = await c.env.DB.prepare('SELECT * FROM vfx_clips WHERE id = ?')
    .bind(id)
    .first<DbVfxClipRow>();
  if (!row || row.status !== 'published') {
    return c.json({ error: '特效短片不存在或已隐藏' }, 404);
  }

  const safeVideoMime = getSafeVideoMime(row.mime_type);
  const rangeHeader = c.req.header('range') ?? null;
  const declaredSize = Number(row.byte_size ?? 0);

  if (rangeHeader !== null) {
    let totalSize = declaredSize;
    if (!Number.isFinite(totalSize) || totalSize <= 0) {
      const head =
        typeof c.env.SCRIPTS_BUCKET.head === 'function'
          ? await c.env.SCRIPTS_BUCKET.head(row.r2_key)
          : null;
      if (head) totalSize = head.size;
    }
    if (Number.isFinite(totalSize) && totalSize > 0) {
      const parsedRange = parseHttpRangeHeader(rangeHeader, totalSize);
      if (parsedRange.status === 'unsatisfiable') {
        return new Response(null, {
          status: 416,
          headers: {
            'Content-Range': `bytes */${totalSize}`,
            'Accept-Ranges': 'bytes',
          },
        });
      }
      if (parsedRange.status === 'range') {
        const length = parsedRange.end - parsedRange.start + 1;
        const obj = await c.env.SCRIPTS_BUCKET.get(row.r2_key, {
          range: { offset: parsedRange.start, length },
        });
        if (!obj) return c.json({ error: 'R2 视频文件丢失' }, 404);
        return new Response(obj.body, {
          status: 206,
          headers: {
            'Content-Type': safeVideoMime,
            'X-Content-Type-Options': 'nosniff',
            'Content-Security-Policy': "default-src 'none'; sandbox",
            'Accept-Ranges': 'bytes',
            'Content-Range': `bytes ${parsedRange.start}-${parsedRange.end}/${totalSize}`,
            'Content-Length': String(length),
            'Cache-Control': 'public, max-age=86400',
          },
        });
      }
    }
  }

  const obj = await c.env.SCRIPTS_BUCKET.get(row.r2_key);
  if (!obj) return c.json({ error: 'R2 视频文件丢失' }, 404);
  if (rangeHeader !== null && (!Number.isFinite(declaredSize) || declaredSize <= 0)) {
    const fallbackRange = parseHttpRangeHeader(rangeHeader, obj.size);
    if (fallbackRange.status === 'unsatisfiable') {
      await obj.body?.cancel().catch(() => {});
      return new Response(null, {
        status: 416,
        headers: {
          'Content-Range': `bytes */${obj.size}`,
          'Accept-Ranges': 'bytes',
        },
      });
    }
  }
  return new Response(obj.body, {
    headers: {
      'Content-Type': safeVideoMime,
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; sandbox",
      'Accept-Ranges': 'bytes',
      'Content-Length': String(obj.size),
      'Cache-Control': 'public, max-age=86400',
    },
  });
});

vfxRoutes.get('/:id/poster', async (c) => {
  const id = c.req.param('id');
  await ensureSchema(c.env.DB);
  const row = await c.env.DB.prepare('SELECT poster_r2_key, status FROM vfx_clips WHERE id = ?')
    .bind(id)
    .first<{ poster_r2_key: string | null; status: string }>();
  if (!row || row.status !== 'published' || !row.poster_r2_key) {
    return c.notFound();
  }
  const obj = await c.env.SCRIPTS_BUCKET.get(row.poster_r2_key);
  if (!obj) return c.notFound();
  const rawStoredMime = (obj.httpMetadata?.contentType || '').split(';')[0].trim().toLowerCase();
  const storedMime = rawStoredMime === 'image/jpg' ? 'image/jpeg' : rawStoredMime;
  if (storedMime && !ALLOWED_POSTER_MIMES.has(storedMime)) {
    return new Response(null, {
      status: 415,
      headers: {
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'; sandbox",
      },
    });
  }
  const safePosterMime = storedMime && ALLOWED_POSTER_MIMES.has(storedMime) ? storedMime : 'image/jpeg';
  return new Response(obj.body, {
    headers: {
      'Content-Type': safePosterMime,
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; sandbox",
      'Cache-Control': 'public, max-age=86400',
    },
  });
});

vfxRoutes.get('/:id/download', async (c) => {
  const id = c.req.param('id');
  await ensureSchema(c.env.DB);
  const row = await c.env.DB.prepare('SELECT * FROM vfx_clips WHERE id = ?')
    .bind(id)
    .first<DbVfxClipRow>();
  if (!row || row.status !== 'published') {
    return c.json({ error: '特效短片不存在或已隐藏' }, 404);
  }

  const obj = await c.env.SCRIPTS_BUCKET.get(row.r2_key);
  if (!obj) return c.json({ error: 'R2 视频文件丢失' }, 404);

  const inc = c.env.DB.prepare('UPDATE vfx_clips SET downloads_count = downloads_count + 1 WHERE id = ?')
    .bind(id)
    .run()
    .catch(() => {});
  try {
    c.executionCtx.waitUntil(inc);
  } catch {
    await inc;
  }

  return new Response(obj.body, {
    headers: {
      'Content-Type': getSafeVideoMime(row.mime_type),
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; sandbox",
      'Content-Length': String(obj.size),
      'Content-Disposition': `attachment; filename*=UTF-8''${encodeURIComponent(row.filename)}`,
    },
  });
});

vfxRoutes.post('/:id/like', async (c) => {
  const id = c.req.param('id');
  await ensureSchema(c.env.DB);
  const row = await c.env.DB.prepare('SELECT id, likes_count, status FROM vfx_clips WHERE id = ?')
    .bind(id)
    .first<{ id: string; likes_count: number; status: string }>();
  if (!row || row.status !== 'published') {
    return c.json({ error: '特效短片不存在' }, 404);
  }

  const ip = getClientIp(c.req.raw);
  const rl = await checkRateLimit(c.env.DB, ip, `vfx_like:${id}`, 1, 3600);
  if (!rl.allowed) {
    return c.json({ ok: true, id, likesCount: Number(row.likes_count ?? 0), alreadyLiked: true });
  }

  await c.env.DB.prepare('UPDATE vfx_clips SET likes_count = likes_count + 1 WHERE id = ?')
    .bind(id)
    .run();

  return c.json({ ok: true, id, likesCount: Number(row.likes_count ?? 0) + 1, alreadyLiked: false });
});

vfxRoutes.delete('/:id', async (c) => {
  const id = c.req.param('id');
  await ensureSchema(c.env.DB);
  const ip = getClientIp(c.req.raw);
  const rl = await checkRateLimit(c.env.DB, ip, 'vfx_delete', 15, 600);
  if (!rl.allowed) {
    return c.json(
      { error: `删除特效短片过于频繁，请 ${rl.retryAfterSec} 秒后再试。` },
      429,
      { 'Retry-After': String(rl.retryAfterSec) },
    );
  }

  const token = c.req.header('x-manage-token')?.trim();
  if (!token) return c.json({ error: '缺少作者管理口令 (X-Manage-Token)' }, 401);

  const row = await c.env.DB.prepare('SELECT * FROM vfx_clips WHERE id = ?')
    .bind(id)
    .first<DbVfxClipRow>();
  if (!row) return c.json({ error: '特效短片不存在' }, 404);
  if (!row.manage_token_hash || !(await constantTimeEqual(await sha256Hex(token), row.manage_token_hash))) {
    return c.json({ error: '作者管理口令不正确' }, 403);
  }

  await deleteVfxClipAndFiles(c.env, row);
  return c.json({ ok: true, deletedId: id });
});
