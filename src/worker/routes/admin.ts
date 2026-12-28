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
import { checkAdminAuth } from '../security.ts';

const adminStatusSchema = z.object({
  status: z.enum(['published', 'flagged', 'rejected']),
});

const adminVfxStatusSchema = z.object({
  status: z.enum(['published', 'hidden']),
});

export const adminRoutes = new Hono<{ Bindings: Bindings }>();

adminRoutes.use('*', async (c, next) => {
  const auth = await checkAdminAuth(c.req.raw, c.env);
  if (!auth.ok) {
    return c.json(
      { error: '未授权访问管理后台：请配置 Cloudflare Access 或提供正确的 X-Admin-Key。' },
      401,
    );
  }
  await next();
});

adminRoutes.get('/scripts', async (c) => {
  await ensureSchema(c.env.DB);
  const auth = await checkAdminAuth(c.req.raw, c.env);
  const { results } = await c.env.DB.prepare(
    'SELECT * FROM scripts ORDER BY created_at DESC LIMIT 200',
  ).all<DbScriptRow>();

  const scripts = (results ?? []).map(rowToRecord);
  const stats = {
    total: scripts.length,
    published: scripts.filter((s) => s.status === 'published').length,
    flagged: scripts.filter((s) => s.status === 'flagged').length,
    auditing: scripts.filter((s) => s.status === 'auditing').length,
    rejected: scripts.filter((s) => s.status === 'rejected').length,
    totalBytes: scripts.reduce((sum, s) => sum + s.byteSize, 0),
  };

  return c.json({ auth, stats, scripts });
});

adminRoutes.patch('/scripts/:id/status', async (c) => {
  const id = c.req.param('id');
  const rawBody = await c.req.json().catch(() => null);
  const parsed = adminStatusSchema.safeParse(rawBody);
  if (!parsed.success) {
    return c.json({ error: '无效的状态值' }, 400);
  }

  await ensureSchema(c.env.DB);
  const row = await c.env.DB.prepare('SELECT id FROM scripts WHERE id = ?').bind(id).first();
  if (!row) return c.json({ error: '脚本不存在' }, 404);

  const now = new Date().toISOString();
  await c.env.DB.prepare('UPDATE scripts SET status = ?, updated_at = ? WHERE id = ?')
    .bind(parsed.data.status, now, id)
    .run();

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
  return c.json({ ok: true, deletedId: id });
});

adminRoutes.get('/vfx', async (c) => {
  await ensureSchema(c.env.DB);
  const { results } = await c.env.DB.prepare(
    'SELECT * FROM vfx_clips ORDER BY created_at DESC LIMIT 200',
  ).all<DbVfxClipRow>();

  const clips = (results ?? []).map(vfxRowToRecord);
  return c.json({
    clips,
    stats: {
      total: clips.length,
      published: clips.filter((v) => v.status === 'published').length,
      hidden: clips.filter((v) => v.status === 'hidden').length,
      totalBytes: clips.reduce((sum, v) => sum + v.byteSize, 0),
    },
  });
});

adminRoutes.patch('/vfx/:id/status', async (c) => {
  const id = c.req.param('id');
  const rawBody = await c.req.json().catch(() => null);
  const parsed = adminVfxStatusSchema.safeParse(rawBody);
  if (!parsed.success) return c.json({ error: '无效状态值' }, 400);

  await ensureSchema(c.env.DB);
  const existing = await c.env.DB.prepare('SELECT id FROM vfx_clips WHERE id = ?').bind(id).first();
  if (!existing) return c.json({ error: '特效短片不存在' }, 404);

  const now = new Date().toISOString();
  await c.env.DB.prepare('UPDATE vfx_clips SET status = ?, updated_at = ? WHERE id = ?')
    .bind(parsed.data.status, now, id)
    .run();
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
  return c.json({ ok: true, deletedId: id });
});
