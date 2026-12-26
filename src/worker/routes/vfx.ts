import { Hono } from 'hono';
import type { VfxBlendHint } from '../../shared/types.ts';
import {
  normalizeVfxTags,
  parseByteRange,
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
  generateManageToken,
  getClientIp,
  sha256Hex,
  verifyTurnstileToken,
} from '../security.ts';

const VALID_BLEND_HINTS = new Set<VfxBlendHint>(['screen_add', 'luma_matte', 'alpha', 'normal']);

function isUploadedFile(entry: unknown): entry is File {
  return (
    typeof entry === 'object' &&
    entry !== null &&
    'arrayBuffer' in entry &&
    'name' in entry &&
    'size' in entry
  );
}

function guessVideoMime(filename: string, provided?: string): string {
  if (provided && provided.startsWith('video/')) return provided;
  if (/\.webm$/i.test(filename)) return 'video/webm';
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
    form = await c.req.formData();
  } catch {
    return c.json({ error: '请求必须是 multipart/form-data 格式' }, 400);
  }

  const turnstileToken = String(form.get('turnstileToken') || '');
  const tsCheck = await verifyTurnstileToken(c.env.TURNSTILE_SECRET_KEY, turnstileToken, ip);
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

  const id = crypto.randomUUID();
  const safeName = sanitizeFilename(videoEntry.name, false);
  const mimeType = guessVideoMime(safeName, videoEntry.type);
  const videoR2Key = `vfx/${id}/${safeName}`;
  const videoBytes = await videoEntry.arrayBuffer();

  await c.env.SCRIPTS_BUCKET.put(videoR2Key, videoBytes, {
    httpMetadata: { contentType: mimeType },
    customMetadata: { vfxId: id, filename: safeName },
  });

  let posterR2Key: string | null = null;
  const posterEntry: unknown = form.get('poster');
  if (isUploadedFile(posterEntry) && posterEntry.size > 0 && posterEntry.size <= VFX_MAX_POSTER_BYTES) {
    posterR2Key = `vfx/${id}/poster.jpg`;
    await c.env.SCRIPTS_BUCKET.put(posterR2Key, await posterEntry.arrayBuffer(), {
      httpMetadata: { contentType: posterEntry.type || 'image/jpeg' },
      customMetadata: { vfxId: id, role: 'poster' },
    });
  }

  const manageToken = generateManageToken();
  const manageTokenHash = await sha256Hex(manageToken);
  const now = new Date().toISOString();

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
      videoBytes.byteLength,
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

  const clip = vfxRowToRecord({
    id,
    title,
    description,
    author,
    filename: safeName,
    mime_type: mimeType,
    r2_key: videoR2Key,
    poster_r2_key: posterR2Key,
    byte_size: videoBytes.byteLength,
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

  const rangeHeader = c.req.header('range') ?? null;
  const totalSize = Number(row.byte_size ?? 0);
  const parsedRange = parseByteRange(rangeHeader, totalSize);

  if (parsedRange) {
    const length = parsedRange.end - parsedRange.start + 1;
    const obj = await c.env.SCRIPTS_BUCKET.get(row.r2_key, {
      range: { offset: parsedRange.start, length },
    });
    if (!obj) return c.json({ error: 'R2 视频文件丢失' }, 404);
    return new Response(obj.body, {
      status: 206,
      headers: {
        'Content-Type': row.mime_type || 'video/mp4',
        'Accept-Ranges': 'bytes',
        'Content-Range': `bytes ${parsedRange.start}-${parsedRange.end}/${totalSize}`,
        'Content-Length': String(length),
        'Cache-Control': 'public, max-age=86400',
      },
    });
  }

  const obj = await c.env.SCRIPTS_BUCKET.get(row.r2_key);
  if (!obj) return c.json({ error: 'R2 视频文件丢失' }, 404);
  return new Response(obj.body, {
    headers: {
      'Content-Type': row.mime_type || 'video/mp4',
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
  return new Response(obj.body, {
    headers: {
      'Content-Type': obj.httpMetadata?.contentType || 'image/jpeg',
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

  const inc = c.env.DB.prepare('UPDATE vfx_clips SET downloads_count = downloads_count + 1 WHERE id = ?')
    .bind(id)
    .run()
    .catch(() => {});
  try {
    c.executionCtx.waitUntil(inc);
  } catch {
    await inc;
  }

  const obj = await c.env.SCRIPTS_BUCKET.get(row.r2_key);
  if (!obj) return c.json({ error: 'R2 视频文件丢失' }, 404);

  return new Response(obj.body, {
    headers: {
      'Content-Type': row.mime_type || 'video/mp4',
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
  const token = c.req.header('x-manage-token')?.trim();
  if (!token) return c.json({ error: '缺少作者管理口令 (X-Manage-Token)' }, 401);

  await ensureSchema(c.env.DB);
  const row = await c.env.DB.prepare('SELECT * FROM vfx_clips WHERE id = ?')
    .bind(id)
    .first<DbVfxClipRow>();
  if (!row) return c.json({ error: '特效短片不存在' }, 404);
  if (!row.manage_token_hash || (await sha256Hex(token)) !== row.manage_token_hash) {
    return c.json({ error: '作者管理口令不正确' }, 403);
  }

  await deleteVfxClipAndFiles(c.env, row);
  return c.json({ ok: true, deletedId: id });
});
