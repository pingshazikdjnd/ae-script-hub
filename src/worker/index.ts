import { Hono } from 'hono';
import { z } from 'zod';
import { scanScriptBundle } from '../shared/static-scanner.ts';
import { SAMPLE_SCRIPTS } from '../shared/sample-scripts.ts';
import {
  ensureSchema,
  rowToRecord,
  UPLOAD_RATE_LIMIT,
  UPLOAD_RATE_WINDOW_SEC,
  type Bindings,
  type DbScriptRow,
} from './db.ts';
import { injectOgMeta } from './og.ts';
import { adminRoutes } from './routes/admin.ts';
import { feedbackRoutes } from './routes/feedback.ts';
import { scriptsRoutes } from './routes/scripts.ts';
import { versionsRoutes } from './routes/versions.ts';
import { vfxRoutes } from './routes/vfx.ts';
import {
  checkRateLimit,
  getClientIp,
  InvalidContentLengthError,
  PayloadTooLargeError,
  readJsonWithLimit,
  validateContentLengthHeader,
} from './security.ts';

const AUDIT_PREVIEW_MAX_FILE_BYTES = 1024 * 1024;
const AUDIT_PREVIEW_MAX_BODY_BYTES = 2 * 1024 * 1024;
const textEncoder = new TextEncoder();
const utf8ByteLength = (str: string) => textEncoder.encode(str).byteLength;

const auditPreviewSchema = z.object({
  source: z
    .string()
    .refine((val) => utf8ByteLength(val) <= AUDIT_PREVIEW_MAX_FILE_BYTES, '主脚本不能超过 1MB'),
  filename: z.string().trim().min(1).max(120).optional().default('script.jsx'),
  companions: z
    .array(
      z.object({
        name: z.string().trim().min(1).max(120),
        source: z
          .string()
          .refine(
            (val) => utf8ByteLength(val) <= AUDIT_PREVIEW_MAX_FILE_BYTES,
            '单个附属文件不能超过 1MB',
          ),
      }),
    )
    .max(10, '附属文件最多 10 个')
    .optional()
    .default([]),
});

const app = new Hono<{ Bindings: Bindings }>();

app.get('/api/health', async (c) => {
  let d1Ok = false;
  try {
    await ensureSchema(c.env.DB);
    d1Ok = true;
  } catch {
    d1Ok = false;
  }

  return c.json({
    ok: true,
    bindings: {
      d1: d1Ok,
      r2: Boolean(c.env.SCRIPTS_BUCKET),
      ai: Boolean(c.env.AI),
    },
    aiModel: c.env.AI_MODEL || '@cf/meta/llama-3.1-8b-instruct',
    turnstileEnabled: Boolean(c.env.TURNSTILE_SITE_KEY && c.env.TURNSTILE_SECRET_KEY),
  });
});

app.get('/api/config', (c) => {
  return c.json({
    turnstileSiteKey: c.env.TURNSTILE_SITE_KEY || '',
    publicUploadEnabled: c.env.PUBLIC_UPLOAD_ENABLED !== 'false',
    uploadRateLimit: {
      max: UPLOAD_RATE_LIMIT,
      windowSec: UPLOAD_RATE_WINDOW_SEC,
    },
  });
});

app.post('/api/audit/preview', async (c) => {
  try {
    validateContentLengthHeader(c.req.raw, AUDIT_PREVIEW_MAX_BODY_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return c.json({ error: '请求体过大，预检上限为 2MB' }, 413);
    }
    if (err instanceof InvalidContentLengthError) {
      return c.json({ error: 'Content-Length 请求头格式不合法' }, 400);
    }
    throw err;
  }

  await ensureSchema(c.env.DB);
  const ip = getClientIp(c.req.raw);
  const rl = await checkRateLimit(c.env.DB, ip, 'audit_preview', 30, 600);
  if (!rl.allowed) {
    return c.json(
      { error: `预检请求过于频繁，请 ${rl.retryAfterSec} 秒后再试。` },
      429,
      { 'Retry-After': String(rl.retryAfterSec) },
    );
  }

  let rawBody: unknown;
  try {
    rawBody = await readJsonWithLimit(c.req.raw, AUDIT_PREVIEW_MAX_BODY_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return c.json({ error: '请求体过大，预检上限为 2MB' }, 413);
    }
    if (err instanceof InvalidContentLengthError) {
      return c.json({ error: 'Content-Length 请求头格式不合法' }, 400);
    }
    throw err;
  }
  const parsed = auditPreviewSchema.safeParse(rawBody);
  if (!parsed.success) {
    return c.json({ error: parsed.error.issues[0]?.message || '预检参数不合法' }, 400);
  }

  const totalBytes =
    utf8ByteLength(parsed.data.source) +
    parsed.data.companions.reduce((sum, item) => sum + utf8ByteLength(item.source), 0);
  if (totalBytes > AUDIT_PREVIEW_MAX_BODY_BYTES) {
    return c.json({ error: '代码总长度超出 2MB 上限' }, 413);
  }

  const report = scanScriptBundle(
    parsed.data.source,
    parsed.data.filename,
    parsed.data.companions,
  );
  return c.json({ report });
});

app.route('/api/scripts', scriptsRoutes);
app.route('/api/scripts', versionsRoutes);
app.route('/api/scripts', feedbackRoutes);
app.route('/api/vfx', vfxRoutes);
app.route('/api/admin', adminRoutes);

// Dynamic Open Graph social preview meta injection for `/s/:id` share links
app.get('/s/:id', async (c) => {
  if (!c.env.ASSETS) {
    return c.notFound();
  }
  const indexUrl = new URL('/index.html', c.req.url);
  const assetRes = await c.env.ASSETS.fetch(new Request(indexUrl));
  const contentType = assetRes.headers.get('content-type') || '';
  if (!assetRes.ok || !contentType.includes('text/html')) {
    return assetRes;
  }

  const id = c.req.param('id');
  const html = await assetRes.text();

  const sample = SAMPLE_SCRIPTS.find((s) => s.id === id);
  if (sample) {
    const injected = injectOgMeta(html, {
      title: sample.title,
      description: sample.description,
      author: sample.author,
      url: c.req.url,
      tier: sample.aiAudit?.verdict ?? sample.staticReport.classification,
    });
    return c.html(injected);
  }

  try {
    await ensureSchema(c.env.DB);
    const row = await c.env.DB.prepare('SELECT * FROM scripts WHERE id = ?')
      .bind(id)
      .first<DbScriptRow>();
    if (row && row.status !== 'rejected') {
      const rec = rowToRecord(row);
      const injected = injectOgMeta(html, {
        title: rec.title,
        description: rec.description || rec.aiAudit?.summary || '',
        author: rec.author,
        url: c.req.url,
        tier: rec.aiAudit?.verdict ?? rec.staticReport.classification,
      });
      return c.html(injected);
    }
  } catch {
    // Serve unmodified SPA HTML on transient DB errors
  }

  return c.html(html);
});

export default app;
