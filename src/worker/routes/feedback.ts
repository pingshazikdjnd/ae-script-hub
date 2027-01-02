import { Hono } from 'hono';
import { z } from 'zod';
import { SAMPLE_SCRIPTS } from '../../shared/sample-scripts.ts';
import {
  ensureSchema,
  feedbackRowToRecord,
  type Bindings,
  type DbScriptFeedbackRow,
  type DbScriptRow,
} from '../db.ts';
import {
  checkAdminAuth,
  checkRateLimit,
  constantTimeEqual,
  getClientIp,
  InvalidContentLengthError,
  PayloadTooLargeError,
  readJsonWithLimit,
  resolveExpectedTurnstileHostnames,
  sha256Hex,
  validateContentLengthHeader,
  verifyTurnstileToken,
  type AdminAuthResult,
} from '../security.ts';

const FEEDBACK_MAX_BODY_BYTES = 16 * 1024;

const createFeedbackSchema = z.object({
  authorName: z.string().trim().max(40).optional().default('匿名用户'),
  aeVersion: z.string().trim().max(30).optional().default(''),
  osPlatform: z.string().trim().max(24).optional().default(''),
  verdict: z.enum(['works', 'issue', 'comment']).optional().default('works'),
  content: z.string().trim().min(2, '反馈内容至少 2 个字').max(600, '反馈内容不能超过 600 字'),
  turnstileToken: z.string().max(2048).optional(),
});

const manageFeedbackSchema = z.object({
  isPinned: z.boolean().optional(),
  authorReply: z.string().trim().max(500).nullable().optional(),
});

async function canModerateFeedback(
  req: Request,
  env: Bindings,
  scriptRow: DbScriptRow | null,
  precheckedAdmin?: AdminAuthResult,
): Promise<{ allowed: boolean; isAdmin: boolean }> {
  const admin = precheckedAdmin ?? (await checkAdminAuth(req, env));
  if (admin.ok) {
    return { allowed: true, isAdmin: true };
  }
  const manageToken = req.headers.get('x-manage-token')?.trim();
  if (manageToken && scriptRow?.manage_token_hash && scriptRow.status !== 'rejected') {
    if (await constantTimeEqual(await sha256Hex(manageToken), scriptRow.manage_token_hash)) {
      return { allowed: true, isAdmin: false };
    }
  }
  return { allowed: false, isAdmin: false };
}

export const feedbackRoutes = new Hono<{ Bindings: Bindings }>();

feedbackRoutes.get('/:id/feedback', async (c) => {
  const id = c.req.param('id');
  await ensureSchema(c.env.DB);

  const isSample = SAMPLE_SCRIPTS.some((s) => s.id === id);
  if (!isSample) {
    const scriptRow = await c.env.DB.prepare('SELECT id, status FROM scripts WHERE id = ?')
      .bind(id)
      .first<{ id: string; status: string }>();
    if (!scriptRow || scriptRow.status === 'rejected') {
      return c.json({ error: '脚本不存在或已被下架' }, 404);
    }
  }

  const { results } = isSample
    ? await c.env.DB.prepare(
        `SELECT * FROM script_feedback
         WHERE script_id = ?
         ORDER BY is_pinned DESC, created_at DESC
         LIMIT 80`,
      )
        .bind(id)
        .all<DbScriptFeedbackRow>()
    : await c.env.DB.prepare(
        `SELECT f.* FROM script_feedback f
         INNER JOIN scripts s ON s.id = f.script_id
         WHERE f.script_id = ? AND s.status != 'rejected'
         ORDER BY f.is_pinned DESC, f.created_at DESC
         LIMIT 80`,
      )
        .bind(id)
        .all<DbScriptFeedbackRow>();

  const items = (results ?? []).map(feedbackRowToRecord);
  let worksCount = 0;
  let issueCount = 0;
  for (const it of items) {
    if (it.verdict === 'works') worksCount++;
    else if (it.verdict === 'issue') issueCount++;
  }

  return c.json({
    feedback: items,
    summary: {
      total: items.length,
      worksCount,
      issueCount,
    },
  });
});

feedbackRoutes.post('/:id/feedback', async (c) => {
  try {
    validateContentLengthHeader(c.req.raw, FEEDBACK_MAX_BODY_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return c.json({ error: '请求体过大，反馈内容上限为 16KB' }, 413);
    }
    if (err instanceof InvalidContentLengthError) {
      return c.json({ error: 'Content-Length 请求头格式不合法' }, 400);
    }
    throw err;
  }

  if (c.env.TURNSTILE_SITE_KEY?.trim() && !c.env.TURNSTILE_SECRET_KEY?.trim()) {
    return c.json({ error: '服务器人机验证配置不完整（缺少 TURNSTILE_SECRET_KEY），已暂停提交反馈。' }, 503);
  }

  const id = c.req.param('id');
  await ensureSchema(c.env.DB);

  const isSample = SAMPLE_SCRIPTS.some((s) => s.id === id);
  if (!isSample) {
    const row = await c.env.DB.prepare('SELECT id, status FROM scripts WHERE id = ?')
      .bind(id)
      .first<{ id: string; status: string }>();
    if (!row || row.status === 'rejected') {
      return c.json({ error: '脚本不存在或已被下架' }, 404);
    }
  }

  const ip = getClientIp(c.req.raw);
  const rl = await checkRateLimit(c.env.DB, ip, 'feedback', 6, 600);
  if (!rl.allowed) {
    return c.json(
      { error: `提交反馈过于频繁，请 ${rl.retryAfterSec} 秒后再试。` },
      429,
      { 'Retry-After': String(rl.retryAfterSec) },
    );
  }

  let rawBody: unknown;
  try {
    rawBody = await readJsonWithLimit(c.req.raw, FEEDBACK_MAX_BODY_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return c.json({ error: '请求体过大，反馈内容上限为 16KB' }, 413);
    }
    if (err instanceof InvalidContentLengthError) {
      return c.json({ error: 'Content-Length 请求头格式不合法' }, 400);
    }
    throw err;
  }
  const parsed = createFeedbackSchema.safeParse(rawBody);
  if (!parsed.success) {
    return c.json({ error: parsed.error.issues[0]?.message || '反馈参数不合法' }, 400);
  }

  const tsCheck = await verifyTurnstileToken(c.env.TURNSTILE_SECRET_KEY, parsed.data.turnstileToken, ip, {
    siteKey: c.env.TURNSTILE_SITE_KEY,
    ...resolveExpectedTurnstileHostnames(c.req.url, c.env.TURNSTILE_ALLOWED_HOSTNAMES),
  });
  if (!tsCheck.ok) {
    return c.json({ error: tsCheck.error || '人机验证失败' }, 400);
  }

  const feedbackId = crypto.randomUUID();
  const ipHash = await sha256Hex(`fb:${ip}`);
  const now = new Date().toISOString();
  const authorName = parsed.data.authorName || '匿名用户';

  if (isSample) {
    await c.env.DB.prepare(
      `INSERT INTO script_feedback (
        id, script_id, author_name, ae_version, os_platform, verdict, content,
        is_pinned, author_reply, author_replied_at, ip_hash, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, ?, ?)`,
    )
      .bind(
        feedbackId,
        id,
        authorName,
        parsed.data.aeVersion,
        parsed.data.osPlatform,
        parsed.data.verdict,
        parsed.data.content,
        ipHash,
        now,
      )
      .run();
  } else {
    const insertRes = await c.env.DB.prepare(
      `INSERT INTO script_feedback (
        id, script_id, author_name, ae_version, os_platform, verdict, content,
        is_pinned, author_reply, author_replied_at, ip_hash, created_at
      )
      SELECT ?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, ?, ?
      WHERE EXISTS (SELECT 1 FROM scripts WHERE id = ? AND status != 'rejected')`,
    )
      .bind(
        feedbackId,
        id,
        authorName,
        parsed.data.aeVersion,
        parsed.data.osPlatform,
        parsed.data.verdict,
        parsed.data.content,
        ipHash,
        now,
        id,
      )
      .run();
    if (Number(insertRes.meta?.changes ?? 0) === 0) {
      return c.json({ error: '脚本不存在或不可评论' }, 404);
    }
  }

  return c.json(
    {
      item: {
        id: feedbackId,
        scriptId: id,
        authorName,
        aeVersion: parsed.data.aeVersion,
        osPlatform: parsed.data.osPlatform,
        verdict: parsed.data.verdict,
        content: parsed.data.content,
        isPinned: false,
        authorReply: null,
        authorRepliedAt: null,
        createdAt: now,
      },
    },
    201,
  );
});

feedbackRoutes.patch('/:id/feedback/:feedbackId', async (c) => {
  try {
    validateContentLengthHeader(c.req.raw, FEEDBACK_MAX_BODY_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return c.json({ error: '请求体过大，反馈内容上限为 16KB' }, 413);
    }
    if (err instanceof InvalidContentLengthError) {
      return c.json({ error: 'Content-Length 请求头格式不合法' }, 400);
    }
    throw err;
  }

  const id = c.req.param('id');
  const feedbackId = c.req.param('feedbackId');
  await ensureSchema(c.env.DB);

  const adminAuth = await checkAdminAuth(c.req.raw, c.env);
  if (!adminAuth.ok) {
    const rl = await checkRateLimit(c.env.DB, getClientIp(c.req.raw), 'feedback_moderate', 30, 600);
    if (!rl.allowed) {
      return c.json(
        { error: `反馈管理操作过于频繁，请 ${rl.retryAfterSec} 秒后再试。` },
        429,
        { 'Retry-After': String(rl.retryAfterSec) },
      );
    }
  }

  const scriptRow = await c.env.DB.prepare('SELECT * FROM scripts WHERE id = ?')
    .bind(id)
    .first<DbScriptRow>();
  const auth = await canModerateFeedback(c.req.raw, c.env, scriptRow, adminAuth);
  if (!auth.allowed) {
    return c.json({ error: '需要作者管理口令或管理员权限' }, 403);
  }

  const existing = await c.env.DB.prepare(
    'SELECT * FROM script_feedback WHERE id = ? AND script_id = ?',
  )
    .bind(feedbackId, id)
    .first<DbScriptFeedbackRow>();
  if (!existing) return c.json({ error: '反馈记录不存在' }, 404);

  let rawBody: unknown;
  try {
    rawBody = await readJsonWithLimit(c.req.raw, FEEDBACK_MAX_BODY_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return c.json({ error: '请求体过大，反馈内容上限为 16KB' }, 413);
    }
    if (err instanceof InvalidContentLengthError) {
      return c.json({ error: 'Content-Length 请求头格式不合法' }, 400);
    }
    throw err;
  }
  const parsed = manageFeedbackSchema.safeParse(rawBody);
  if (!parsed.success) {
    return c.json({ error: parsed.error.issues[0]?.message || '参数不合法' }, 400);
  }

  const nextPinned = parsed.data.isPinned !== undefined ? (parsed.data.isPinned ? 1 : 0) : existing.is_pinned;
  const hasReplyUpdate = parsed.data.authorReply !== undefined;
  const nextReply = hasReplyUpdate ? parsed.data.authorReply || null : existing.author_reply;
  const nextRepliedAt = hasReplyUpdate
    ? nextReply
      ? new Date().toISOString()
      : null
    : existing.author_replied_at;

  const updateRes = auth.isAdmin
    ? await c.env.DB.prepare(
        `UPDATE script_feedback
         SET is_pinned = ?, author_reply = ?, author_replied_at = ?
         WHERE id = ? AND script_id = ?`,
      )
        .bind(nextPinned, nextReply, nextRepliedAt, feedbackId, id)
        .run()
    : await c.env.DB.prepare(
        `UPDATE script_feedback
         SET is_pinned = ?, author_reply = ?, author_replied_at = ?
         WHERE id = ? AND script_id = ?
           AND EXISTS (SELECT 1 FROM scripts WHERE id = ? AND status != 'rejected')`,
      )
        .bind(nextPinned, nextReply, nextRepliedAt, feedbackId, id, id)
        .run();

  if (!auth.isAdmin && Number(updateRes.meta?.changes ?? 0) === 0) {
    const latestScript = await c.env.DB.prepare('SELECT status FROM scripts WHERE id = ?')
      .bind(id)
      .first<{ status: string }>();
    if (!latestScript || latestScript.status === 'rejected') {
      return c.json({ error: '脚本已被管理员下架，无法操作' }, 403);
    }
    return c.json({ error: '反馈记录不存在' }, 404);
  }

  return c.json({
    item: feedbackRowToRecord({
      ...existing,
      is_pinned: nextPinned,
      author_reply: nextReply,
      author_replied_at: nextRepliedAt,
    }),
  });
});

feedbackRoutes.delete('/:id/feedback/:feedbackId', async (c) => {
  const id = c.req.param('id');
  const feedbackId = c.req.param('feedbackId');
  await ensureSchema(c.env.DB);

  const adminAuth = await checkAdminAuth(c.req.raw, c.env);
  if (!adminAuth.ok) {
    const rl = await checkRateLimit(c.env.DB, getClientIp(c.req.raw), 'feedback_delete', 30, 600);
    if (!rl.allowed) {
      return c.json(
        { error: `反馈删除操作过于频繁，请 ${rl.retryAfterSec} 秒后再试。` },
        429,
        { 'Retry-After': String(rl.retryAfterSec) },
      );
    }
  }

  const scriptRow = await c.env.DB.prepare('SELECT * FROM scripts WHERE id = ?')
    .bind(id)
    .first<DbScriptRow>();
  const auth = await canModerateFeedback(c.req.raw, c.env, scriptRow, adminAuth);
  if (!auth.allowed) {
    return c.json({ error: '需要作者管理口令或管理员权限' }, 403);
  }

  const delRes = auth.isAdmin
    ? await c.env.DB.prepare('DELETE FROM script_feedback WHERE id = ? AND script_id = ?')
        .bind(feedbackId, id)
        .run()
    : await c.env.DB.prepare(
        `DELETE FROM script_feedback
         WHERE id = ? AND script_id = ?
           AND EXISTS (SELECT 1 FROM scripts WHERE id = ? AND status != 'rejected')`,
      )
        .bind(feedbackId, id, id)
        .run();

  if (!auth.isAdmin && Number(delRes.meta?.changes ?? 0) === 0) {
    const latestScript = await c.env.DB.prepare('SELECT status FROM scripts WHERE id = ?')
      .bind(id)
      .first<{ status: string }>();
    if (!latestScript || latestScript.status === 'rejected') {
      return c.json({ error: '脚本已被管理员下架，无法操作' }, 403);
    }
  }

  return c.json({ ok: true, deletedId: feedbackId });
});
