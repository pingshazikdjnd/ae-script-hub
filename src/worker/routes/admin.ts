import { Hono } from 'hono';
import { z } from 'zod';
import {
  deleteScriptAndFiles,
  deleteVfxClipAndFiles,
  ensureSchema,
  rowToRecord,
  vfxRowToRecord,
  type Bindings,
  type DbScriptRow,
  type DbVfxClipRow,
} from '../db.ts';
import {
  checkAdminAuth,
  checkRateLimit,
  getClientIp,
  type AdminAuthResult,
} from '../security.ts';

const adminStatusSchema = z.object({
  status: z.enum(['published', 'flagged', 'rejected']),
});

const adminVfxStatusSchema = z.object({
  status: z.enum(['published', 'hidden']),
});

const VALID_SCRIPT_STATUSES = new Set(['published', 'flagged', 'auditing', 'rejected']);
const VALID_VFX_STATUSES = new Set(['published', 'hidden']);

const MAX_PAGINATION_OFFSET = 1_000_000;

function parsePagination(
  rawLimit: string | undefined,
  rawOffset: string | undefined,
): { limit: number; offset: number } {
  const parsedLimit = rawLimit !== undefined ? Number.parseInt(rawLimit, 10) : Number.NaN;
  const limit = Number.isFinite(parsedLimit) ? Math.max(1, Math.min(500, Math.floor(parsedLimit))) : 200;
  const parsedOffset = rawOffset !== undefined ? Number.parseInt(rawOffset, 10) : Number.NaN;
  const offset =
    Number.isFinite(parsedOffset) && parsedOffset >= 0
      ? Math.min(MAX_PAGINATION_OFFSET, Math.floor(parsedOffset))
      : 0;
  return { limit, offset };
}

function logAdminAudit(
  auth: AdminAuthResult,
  entry: {
    action: 'update_status' | 'hard_delete';
    targetType: 'script' | 'vfx';
    targetId: string;
    beforeStatus: string;
    afterStatus: string | null;
  },
): void {
  console.info(
    JSON.stringify({
      event: 'admin_audit',
      actor: auth.actor,
      method: auth.method,
      action: entry.action,
      targetType: entry.targetType,
      targetId: entry.targetId,
      beforeStatus: entry.beforeStatus,
      afterStatus: entry.afterStatus,
      at: new Date().toISOString(),
    }),
  );
}

export const adminRoutes = new Hono<{
  Bindings: Bindings;
  Variables: { adminAuth: AdminAuthResult };
}>();

adminRoutes.use('*', async (c, next) => {
  const auth = await checkAdminAuth(c.req.raw, c.env);
  if (!auth.ok) {
    await ensureSchema(c.env.DB);
    const rl = await checkRateLimit(c.env.DB, getClientIp(c.req.raw), 'admin_auth_fail', 15, 600);
    if (!rl.allowed) {
      return c.json(
        { error: `管理后台认证失败次数过多，请 ${rl.retryAfterSec} 秒后再试。` },
        429,
        { 'Retry-After': String(rl.retryAfterSec) },
      );
    }
    return c.json(
      { error: '未授权访问管理后台：请配置 Cloudflare Access 或提供正确的 X-Admin-Key。' },
      401,
    );
  }
  c.set('adminAuth', auth);
  await next();
});

adminRoutes.get('/scripts', async (c) => {
  await ensureSchema(c.env.DB);
  const auth = c.get('adminAuth');
  const { limit, offset } = parsePagination(c.req.query('limit'), c.req.query('offset'));
  const rawStatus = c.req.query('status')?.trim();
  const statusFilter = rawStatus && VALID_SCRIPT_STATUSES.has(rawStatus) ? rawStatus : null;

  const statsRow = await c.env.DB.prepare(
    `SELECT
       COUNT(*) AS total,
       COALESCE(SUM(CASE WHEN status = 'published' THEN 1 ELSE 0 END), 0) AS published,
       COALESCE(SUM(CASE WHEN status = 'flagged' THEN 1 ELSE 0 END), 0) AS flagged,
       COALESCE(SUM(CASE WHEN status = 'auditing' THEN 1 ELSE 0 END), 0) AS auditing,
       COALESCE(SUM(CASE WHEN status = 'rejected' THEN 1 ELSE 0 END), 0) AS rejected,
       COALESCE(SUM(byte_size), 0) AS total_bytes
     FROM scripts`,
  ).first<{
    total: number;
    published: number;
    flagged: number;
    auditing: number;
    rejected: number;
    total_bytes: number;
  }>();

  const { results } = statusFilter
    ? await c.env.DB.prepare(
        'SELECT * FROM scripts WHERE status = ? ORDER BY created_at DESC LIMIT ? OFFSET ?',
      )
        .bind(statusFilter, limit, offset)
        .all<DbScriptRow>()
    : await c.env.DB.prepare(
        'SELECT * FROM scripts ORDER BY created_at DESC LIMIT ? OFFSET ?',
      )
        .bind(limit, offset)
        .all<DbScriptRow>();

  const scripts = (results ?? []).map(rowToRecord);
  const stats = {
    total: Number(statsRow?.total ?? 0),
    published: Number(statsRow?.published ?? 0),
    flagged: Number(statsRow?.flagged ?? 0),
    auditing: Number(statsRow?.auditing ?? 0),
    rejected: Number(statsRow?.rejected ?? 0),
    totalBytes: Number(statsRow?.total_bytes ?? 0),
  };
  const filteredTotal = statusFilter
    ? stats[statusFilter as 'published' | 'flagged' | 'auditing' | 'rejected']
    : stats.total;

  return c.json({
    auth,
    stats,
    scripts,
    pagination: { total: filteredTotal, limit, offset },
  });
});

adminRoutes.patch('/scripts/:id/status', async (c) => {
  const id = c.req.param('id');
  const rawBody = await c.req.json().catch(() => null);
  const parsed = adminStatusSchema.safeParse(rawBody);
  if (!parsed.success) {
    return c.json({ error: '无效的状态值' }, 400);
  }

  await ensureSchema(c.env.DB);
  const row = await c.env.DB.prepare('SELECT id, status FROM scripts WHERE id = ?')
    .bind(id)
    .first<{ id: string; status: string }>();
  if (!row) return c.json({ error: '脚本不存在' }, 404);

  const now = new Date().toISOString();
  const updateRes = await c.env.DB.prepare('UPDATE scripts SET status = ?, updated_at = ? WHERE id = ?')
    .bind(parsed.data.status, now, id)
    .run();
  if (Number(updateRes.meta?.changes ?? 0) === 0) {
    return c.json({ error: '脚本不存在' }, 404);
  }

  logAdminAudit(c.get('adminAuth'), {
    action: 'update_status',
    targetType: 'script',
    targetId: id,
    beforeStatus: row.status,
    afterStatus: parsed.data.status,
  });

  return c.json({ ok: true, id, status: parsed.data.status, updatedAt: now });
});

adminRoutes.delete('/scripts/:id', async (c) => {
  const id = c.req.param('id');
  await ensureSchema(c.env.DB);
  const row = await c.env.DB.prepare('SELECT * FROM scripts WHERE id = ?')
    .bind(id)
    .first<DbScriptRow>();
  if (!row) return c.json({ error: '脚本不存在' }, 404);

  await deleteScriptAndFiles(c.env, row);
  logAdminAudit(c.get('adminAuth'), {
    action: 'hard_delete',
    targetType: 'script',
    targetId: id,
    beforeStatus: row.status,
    afterStatus: null,
  });
  return c.json({ ok: true, deletedId: id });
});

adminRoutes.get('/vfx', async (c) => {
  await ensureSchema(c.env.DB);
  const { limit, offset } = parsePagination(c.req.query('limit'), c.req.query('offset'));
  const rawStatus = c.req.query('status')?.trim();
  const statusFilter = rawStatus && VALID_VFX_STATUSES.has(rawStatus) ? rawStatus : null;

  const statsRow = await c.env.DB.prepare(
    `SELECT
       COUNT(*) AS total,
       COALESCE(SUM(CASE WHEN status = 'published' THEN 1 ELSE 0 END), 0) AS published,
       COALESCE(SUM(CASE WHEN status = 'hidden' THEN 1 ELSE 0 END), 0) AS hidden,
       COALESCE(SUM(byte_size), 0) AS total_bytes
     FROM vfx_clips`,
  ).first<{
    total: number;
    published: number;
    hidden: number;
    total_bytes: number;
  }>();

  const { results } = statusFilter
    ? await c.env.DB.prepare(
        'SELECT * FROM vfx_clips WHERE status = ? ORDER BY created_at DESC LIMIT ? OFFSET ?',
      )
        .bind(statusFilter, limit, offset)
        .all<DbVfxClipRow>()
    : await c.env.DB.prepare(
        'SELECT * FROM vfx_clips ORDER BY created_at DESC LIMIT ? OFFSET ?',
      )
        .bind(limit, offset)
        .all<DbVfxClipRow>();

  const clips = (results ?? []).map(vfxRowToRecord);
  const stats = {
    total: Number(statsRow?.total ?? 0),
    published: Number(statsRow?.published ?? 0),
    hidden: Number(statsRow?.hidden ?? 0),
    totalBytes: Number(statsRow?.total_bytes ?? 0),
  };
  const filteredTotal = statusFilter
    ? stats[statusFilter as 'published' | 'hidden']
    : stats.total;

  return c.json({
    clips,
    stats,
    pagination: { total: filteredTotal, limit, offset },
  });
});

adminRoutes.patch('/vfx/:id/status', async (c) => {
  const id = c.req.param('id');
  const rawBody = await c.req.json().catch(() => null);
  const parsed = adminVfxStatusSchema.safeParse(rawBody);
  if (!parsed.success) return c.json({ error: '无效状态值' }, 400);

  await ensureSchema(c.env.DB);
  const existing = await c.env.DB.prepare('SELECT id, status FROM vfx_clips WHERE id = ?')
    .bind(id)
    .first<{ id: string; status: string }>();
  if (!existing) return c.json({ error: '特效短片不存在' }, 404);

  const now = new Date().toISOString();
  const updateRes = await c.env.DB.prepare('UPDATE vfx_clips SET status = ?, updated_at = ? WHERE id = ?')
    .bind(parsed.data.status, now, id)
    .run();
  if (Number(updateRes.meta?.changes ?? 0) === 0) {
    return c.json({ error: '特效短片不存在' }, 404);
  }

  logAdminAudit(c.get('adminAuth'), {
    action: 'update_status',
    targetType: 'vfx',
    targetId: id,
    beforeStatus: existing.status,
    afterStatus: parsed.data.status,
  });

  return c.json({ ok: true, id, status: parsed.data.status, updatedAt: now });
});

adminRoutes.delete('/vfx/:id', async (c) => {
  const id = c.req.param('id');
  await ensureSchema(c.env.DB);
  const row = await c.env.DB.prepare('SELECT * FROM vfx_clips WHERE id = ?')
    .bind(id)
    .first<DbVfxClipRow>();
  if (!row) return c.json({ error: '特效短片不存在' }, 404);

  await deleteVfxClipAndFiles(c.env, row);
  logAdminAudit(c.get('adminAuth'), {
    action: 'hard_delete',
    targetType: 'vfx',
    targetId: id,
    beforeStatus: row.status,
    afterStatus: null,
  });
  return c.json({ ok: true, deletedId: id });
});
