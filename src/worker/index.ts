import { Hono } from 'hono';
import { scanScriptBundle, type CompanionJsInput } from '../shared/static-scanner.ts';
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
  const body = (await c.req.json().catch(() => ({}))) as {
    source?: string;
    filename?: string;
    companions?: CompanionJsInput[];
  };
  if (typeof body.source !== 'string') {
    return c.json({ error: '缺少 source 字段' }, 400);
  }
  const report = scanScriptBundle(
    body.source,
    body.filename || 'script.jsx',
    Array.isArray(body.companions) ? body.companions : [],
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
