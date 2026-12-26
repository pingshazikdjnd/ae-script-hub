import { Hono } from 'hono';
import { z } from 'zod';
import { scanScriptBundle, type CompanionJsInput } from '../../shared/static-scanner.ts';
import { SAMPLE_SCRIPTS } from '../../shared/sample-scripts.ts';
import type {
  BundleFileMeta,
  ScriptDetail,
  ScriptRecord,
  ScriptStatus,
} from '../../shared/types.ts';
import { runWorkersAiAudit } from '../ai-auditor.ts';
import {
  base64ToUint8Array,
  deleteScriptAndFiles,
  ensureSchema,
  rowToRecord,
  sanitizeFilename,
  UPLOAD_RATE_LIMIT,
  UPLOAD_RATE_WINDOW_SEC,
  type Bindings,
  type DbScriptRow,
} from '../db.ts';
import {
  checkRateLimit,
  generateManageToken,
  getClientIp,
  sha256Hex,
  verifyTurnstileToken,
} from '../security.ts';
import { createZipArchive } from '../zip.ts';

const companionUploadSchema = z.object({
  name: z.string().trim().min(1).max(120),
  content: z.string().max(10 * 1024 * 1024),
  encoding: z.enum(['utf8', 'base64']).optional().default('utf8'),
  mimeType: z.string().max(80).optional().default('application/octet-stream'),
});

const uploadSchema = z.object({
  title: z.string().trim().min(1, '标题不能为空').max(120),
  description: z.string().trim().max(500).optional().default(''),
  author: z.string().trim().max(60).optional().default('Anonymous'),
  filename: z.string().trim().min(1).max(120).optional().default('script.jsx'),
  source: z.string().min(1, '脚本内容不能为空').max(1024 * 1024, '主脚本不能超过 1MB'),
  companions: z.array(companionUploadSchema).max(10, '附属文件最多 10 个').optional().default([]),
  turnstileToken: z.string().max(2048).optional(),
});

const authorUpdateSchema = z.object({
  title: z.string().trim().min(1).max(120).optional(),
  description: z.string().trim().max(500).optional(),
  source: z.string().min(1).max(1024 * 1024).optional(),
  versionLabel: z.string().trim().max(32).optional(),
  changelog: z.string().trim().max(400).optional(),
});

export const scriptsRoutes = new Hono<{ Bindings: Bindings }>();

scriptsRoutes.get('/', async (c) => {
  await ensureSchema(c.env.DB);
  const { results } = await c.env.DB.prepare(
    `SELECT * FROM scripts WHERE status != 'rejected' ORDER BY created_at DESC LIMIT 60`,
  ).all<DbScriptRow>();

  const dbRecords = (results ?? []).map(rowToRecord);
  const sampleRecords: ScriptRecord[] = SAMPLE_SCRIPTS.map(({ source: _src, ...rest }) => rest);

  return c.json({
    scripts: [...dbRecords, ...sampleRecords],
  });
});

scriptsRoutes.get('/:id', async (c) => {
  const id = c.req.param('id');
  const sample = SAMPLE_SCRIPTS.find((s) => s.id === id);
  if (sample) return c.json({ script: sample });

  await ensureSchema(c.env.DB);
  const row = await c.env.DB.prepare('SELECT * FROM scripts WHERE id = ?')
    .bind(id)
    .first<DbScriptRow>();

  if (!row || row.status === 'rejected') {
    return c.json({ error: '脚本不存在或已被下架' }, 404);
  }

  const record = rowToRecord(row);
  // Increment view counter in background
  const incView = c.env.DB.prepare('UPDATE scripts SET views_count = views_count + 1 WHERE id = ?')
    .bind(id)
    .run()
    .catch(() => {});
  try {
    c.executionCtx.waitUntil(incView);
  } catch {
    await incView;
  }

  const obj = await c.env.SCRIPTS_BUCKET.get(row.r2_key);
  const source = obj ? await obj.text() : '// R2 文件对象未找到';

  const companionSources: Record<string, string> = {};
  for (const f of record.files ?? []) {
    if (f.role === 'companion_js' && f.r2Key) {
      const compObj = await c.env.SCRIPTS_BUCKET.get(f.r2Key);
      if (compObj) companionSources[f.name] = await compObj.text();
    }
  }

  const detail: ScriptDetail = {
    ...record,
    viewsCount: record.viewsCount + 1,
    source,
    companionSources: Object.keys(companionSources).length > 0 ? companionSources : undefined,
  };
  return c.json({ script: detail });
});

scriptsRoutes.post('/:id/like', async (c) => {
  const id = c.req.param('id');
  const sample = SAMPLE_SCRIPTS.find((s) => s.id === id);
  if (sample) {
    return c.json({ ok: true, id, likesCount: sample.likesCount + 1, alreadyLiked: false });
  }

  await ensureSchema(c.env.DB);
  const row = await c.env.DB.prepare('SELECT id, likes_count, status FROM scripts WHERE id = ?')
    .bind(id)
    .first<{ id: string; likes_count: number; status: string }>();
  if (!row || row.status === 'rejected') {
    return c.json({ error: '脚本不存在' }, 404);
  }

  const ip = getClientIp(c.req.raw);
  const rl = await checkRateLimit(c.env.DB, ip, `like:${id}`, 1, 3600);
  if (!rl.allowed) {
    return c.json({ ok: true, id, likesCount: Number(row.likes_count ?? 0), alreadyLiked: true });
  }

  await c.env.DB.prepare('UPDATE scripts SET likes_count = likes_count + 1 WHERE id = ?')
    .bind(id)
    .run();

  return c.json({ ok: true, id, likesCount: Number(row.likes_count ?? 0) + 1, alreadyLiked: false });
});

scriptsRoutes.get('/:id/download', async (c) => {
  const id = c.req.param('id');
  const sample = SAMPLE_SCRIPTS.find((s) => s.id === id);
  if (sample) {
    return new Response(sample.source, {
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        'Content-Disposition': `attachment; filename*=UTF-8''${encodeURIComponent(sample.filename)}`,
      },
    });
  }

  await ensureSchema(c.env.DB);
  const row = await c.env.DB.prepare('SELECT * FROM scripts WHERE id = ?')
    .bind(id)
    .first<DbScriptRow>();
  if (!row || row.status === 'rejected') return c.json({ error: '脚本不存在或已被下架' }, 404);

  const record = rowToRecord(row);
  const incDl = c.env.DB.prepare('UPDATE scripts SET downloads_count = downloads_count + 1 WHERE id = ?')
    .bind(id)
    .run()
    .catch(() => {});
  try {
    c.executionCtx.waitUntil(incDl);
  } catch {
    await incDl;
  }

  const bundleFiles = record.files ?? [];

  if (bundleFiles.length > 1) {
    const entries: { name: string; data: Uint8Array }[] = [];
    for (const f of bundleFiles) {
      const key = f.r2Key || row.r2_key;
      const obj = await c.env.SCRIPTS_BUCKET.get(key);
      if (obj) {
        entries.push({ name: f.name, data: new Uint8Array(await obj.arrayBuffer()) });
      }
    }
    const zipBytes = createZipArchive(entries);
    const zipName = `${sanitizeFilename(row.title)}_bundle.zip`;
    return new Response(zipBytes, {
      headers: {
        'Content-Type': 'application/zip',
        'Content-Disposition': `attachment; filename*=UTF-8''${encodeURIComponent(zipName)}`,
      },
    });
  }

  const obj = await c.env.SCRIPTS_BUCKET.get(row.r2_key);
  if (!obj) return c.json({ error: 'R2 脚本文件丢失' }, 404);

  return new Response(obj.body, {
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Content-Disposition': `attachment; filename*=UTF-8''${encodeURIComponent(row.filename)}`,
    },
  });
});

scriptsRoutes.get('/:id/files/:filename', async (c) => {
  const id = c.req.param('id');
  const requestedName = decodeURIComponent(c.req.param('filename'));

  await ensureSchema(c.env.DB);
  const row = await c.env.DB.prepare('SELECT * FROM scripts WHERE id = ?')
    .bind(id)
    .first<DbScriptRow>();
  if (!row || row.status === 'rejected') {
    return c.json({ error: '脚本不存在或已被下架' }, 404);
  }

  const record = rowToRecord(row);
  const target = (record.files ?? []).find((f) => f.name === requestedName);
  if (!target || !target.r2Key) return c.json({ error: '附件不存在' }, 404);

  const obj = await c.env.SCRIPTS_BUCKET.get(target.r2Key);
  if (!obj) return c.json({ error: 'R2 附件对象丢失' }, 404);

  return new Response(obj.body, {
    headers: {
      'Content-Type': target.mimeType || 'application/octet-stream',
      'Cache-Control': 'public, max-age=3600',
    },
  });
});

scriptsRoutes.post('/:id/reaudit', async (c) => {
  const id = c.req.param('id');
  await ensureSchema(c.env.DB);

  const ip = getClientIp(c.req.raw);
  const rl = await checkRateLimit(c.env.DB, ip, 'reaudit', 12, 600);
  if (!rl.allowed) {
    return c.json(
      { error: `重审操作过于频繁，请 ${rl.retryAfterSec} 秒后再试。` },
      429,
      { 'Retry-After': String(rl.retryAfterSec) },
    );
  }

  const row = await c.env.DB.prepare('SELECT * FROM scripts WHERE id = ?')
    .bind(id)
    .first<DbScriptRow>();
  if (!row) return c.json({ error: '脚本不存在' }, 404);

  const record = rowToRecord(row);
  const entryObj = await c.env.SCRIPTS_BUCKET.get(row.r2_key);
  if (!entryObj) return c.json({ error: 'R2 源文件丢失' }, 404);
  const source = await entryObj.text();

  const companionJsFiles: CompanionJsInput[] = [];
  const companionSources: Record<string, string> = {};
  for (const f of record.files ?? []) {
    if (f.role === 'companion_js' && f.r2Key) {
      const obj = await c.env.SCRIPTS_BUCKET.get(f.r2Key);
      if (obj) {
        const txt = await obj.text();
        companionJsFiles.push({ name: f.name, source: txt });
        companionSources[f.name] = txt;
      }
    }
  }

  const staticReport = scanScriptBundle(source, row.filename, companionJsFiles);
  const aiAudit = await runWorkersAiAudit(
    c.env.AI,
    c.env.AI_MODEL,
    source,
    staticReport,
    companionJsFiles,
  );
  const nextStatus: ScriptStatus =
    aiAudit.verdict === 'safe' || aiAudit.verdict === 'privileged' ? 'published' : 'flagged';
  const now = new Date().toISOString();

  await c.env.DB.prepare(
    `UPDATE scripts
     SET status = ?, risk_level = ?, static_report_json = ?, ai_audit_json = ?, tags_json = ?, updated_at = ?
     WHERE id = ?`,
  )
    .bind(
      nextStatus,
      staticReport.riskLevel,
      JSON.stringify(staticReport),
      JSON.stringify(aiAudit),
      JSON.stringify(aiAudit.tags.length > 0 ? aiAudit.tags : record.tags),
      now,
      id,
    )
    .run();

  const updated: ScriptDetail = {
    ...record,
    status: nextStatus,
    riskLevel: staticReport.riskLevel,
    staticReport,
    aiAudit,
    tags: aiAudit.tags.length > 0 ? aiAudit.tags : record.tags,
    updatedAt: now,
    source,
    companionSources: Object.keys(companionSources).length > 0 ? companionSources : undefined,
  };
  return c.json({ script: updated });
});

scriptsRoutes.post('/', async (c) => {
  if (c.env.PUBLIC_UPLOAD_ENABLED === 'false') {
    return c.json({ error: '当前已暂停公开投稿' }, 403);
  }

  await ensureSchema(c.env.DB);
  const ip = getClientIp(c.req.raw);

  const rl = await checkRateLimit(c.env.DB, ip, 'upload', UPLOAD_RATE_LIMIT, UPLOAD_RATE_WINDOW_SEC);
  if (!rl.allowed) {
    return c.json(
      { error: `上传频率超出限制（每 10 分钟最多 ${UPLOAD_RATE_LIMIT} 次），请 ${rl.retryAfterSec} 秒后再试。` },
      429,
      { 'Retry-After': String(rl.retryAfterSec) },
    );
  }

  const rawBody = await c.req.json().catch(() => null);
  const parsed = uploadSchema.safeParse(rawBody);
  if (!parsed.success) {
    return c.json({ error: parsed.error.issues[0]?.message || '请求参数不合法' }, 400);
  }

  const { title, description, author, source, companions, turnstileToken } = parsed.data;
  const tsCheck = await verifyTurnstileToken(c.env.TURNSTILE_SECRET_KEY, turnstileToken, ip);
  if (!tsCheck.ok) {
    return c.json({ error: tsCheck.error || '人机验证失败' }, 400);
  }

  const filename = sanitizeFilename(parsed.data.filename, true);
  const id = crypto.randomUUID();
  const entryR2Key = `scripts/${id}/bundle/${filename}`;
  const now = new Date().toISOString();
  const encoder = new TextEncoder();
  const entryBytes = encoder.encode(source).byteLength;

  const manageToken = generateManageToken();
  const manageTokenHash = await sha256Hex(manageToken);

  const bundleFiles: BundleFileMeta[] = [
    {
      name: filename,
      role: 'entry',
      mimeType: 'text/plain; charset=utf-8',
      byteSize: entryBytes,
      r2Key: entryR2Key,
    },
  ];
  const companionJsFiles: CompanionJsInput[] = [];
  const companionSources: Record<string, string> = {};
  let totalBundleBytes = entryBytes;

  await c.env.SCRIPTS_BUCKET.put(entryR2Key, source, {
    httpMetadata: { contentType: 'text/plain; charset=utf-8' },
    customMetadata: { scriptId: id, role: 'entry', filename },
  });

  const usedNames = new Set<string>([filename]);
  for (const comp of companions) {
    const safeName = sanitizeFilename(comp.name, false);
    if (usedNames.has(safeName)) continue;
    usedNames.add(safeName);

    const isJs = /\.(js|mjs|cjs|jsx)$/i.test(safeName);
    const compKey = `scripts/${id}/bundle/${safeName}`;
    const bytes = comp.encoding === 'base64' ? base64ToUint8Array(comp.content) : encoder.encode(comp.content);

    totalBundleBytes += bytes.byteLength;
    if (totalBundleBytes > 12 * 1024 * 1024) {
      return c.json({ error: '脚本包总大小不能超过 12MB' }, 400);
    }

    await c.env.SCRIPTS_BUCKET.put(compKey, bytes, {
      httpMetadata: { contentType: comp.mimeType || 'application/octet-stream' },
      customMetadata: { scriptId: id, role: isJs ? 'companion_js' : 'asset', filename: safeName },
    });

    bundleFiles.push({
      name: safeName,
      role: isJs ? 'companion_js' : 'asset',
      mimeType: comp.mimeType || (isJs ? 'text/javascript; charset=utf-8' : 'application/octet-stream'),
      byteSize: bytes.byteLength,
      r2Key: compKey,
    });

    if (isJs) {
      const textSource = comp.encoding === 'base64' ? new TextDecoder().decode(bytes) : comp.content;
      companionJsFiles.push({ name: safeName, source: textSource });
      companionSources[safeName] = textSource;
    }
  }

  const staticReport = scanScriptBundle(source, filename, companionJsFiles);
  const initialTags: string[] = [];
  if (staticReport.stats.hasScriptUI) initialTags.push('ScriptUI');
  if (staticReport.stats.hasCompOps) initialTags.push('合成动效');
  if (bundleFiles.length > 1) initialTags.push('多文件脚本包');
  if (staticReport.classification === 'privileged') initialTags.push('高权限工具');
  if (initialTags.length === 0) initialTags.push('AE脚本');

  await c.env.DB.prepare(
    `INSERT INTO scripts (
      id, title, description, author, filename, r2_key, byte_size,
      tags_json, status, risk_level, static_report_json, ai_audit_json, files_json,
      manage_token_hash, has_script_ui, has_comp_preview, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      id,
      title,
      description,
      author || 'Anonymous',
      filename,
      entryR2Key,
      totalBundleBytes,
      JSON.stringify(initialTags),
      'auditing',
      staticReport.riskLevel,
      JSON.stringify(staticReport),
      null,
      JSON.stringify(bundleFiles),
      manageTokenHash,
      staticReport.stats.hasScriptUI ? 1 : 0,
      staticReport.stats.hasCompOps ? 1 : 0,
      now,
      now,
    )
    .run();

  // Persist immutable v1 snapshot for version history & diff
  const v1Key = `scripts/${id}/versions/v1/${filename}`;
  await c.env.SCRIPTS_BUCKET.put(v1Key, source, {
    httpMetadata: { contentType: 'text/plain; charset=utf-8' },
  });
  await c.env.DB.prepare(
    `INSERT INTO script_versions (
      id, script_id, version_number, version_label, changelog, filename, r2_key, byte_size, risk_level, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      crypto.randomUUID(),
      id,
      1,
      'v1.0',
      '首次发布',
      filename,
      v1Key,
      entryBytes,
      staticReport.riskLevel,
      now,
    )
    .run();

  const auditTask = (async () => {
    const aiAudit = await runWorkersAiAudit(
      c.env.AI,
      c.env.AI_MODEL,
      source,
      staticReport,
      companionJsFiles,
    );
    const nextStatus: ScriptStatus =
      aiAudit.verdict === 'safe' || aiAudit.verdict === 'privileged' ? 'published' : 'flagged';
    const mergedTags = aiAudit.tags.length > 0 ? aiAudit.tags : initialTags;
    const finalDescription = description || aiAudit.summary;

    await c.env.DB.prepare(
      `UPDATE scripts
       SET status = ?, ai_audit_json = ?, tags_json = ?, description = ?, updated_at = ?
       WHERE id = ?`,
    )
      .bind(
        nextStatus,
        JSON.stringify(aiAudit),
        JSON.stringify(mergedTags),
        finalDescription,
        new Date().toISOString(),
        id,
      )
      .run();
  })();

  try {
    c.executionCtx.waitUntil(auditTask);
  } catch {
    await auditTask;
  }

  const createdDetail: ScriptDetail = {
    id,
    title,
    description,
    author: author || 'Anonymous',
    filename,
    byteSize: totalBundleBytes,
    tags: initialTags,
    status: 'auditing',
    riskLevel: staticReport.riskLevel,
    staticReport,
    aiAudit: null,
    files: bundleFiles,
    hasScriptUI: staticReport.stats.hasScriptUI,
    hasCompPreview: staticReport.stats.hasCompOps,
    viewsCount: 0,
    downloadsCount: 0,
    likesCount: 0,
    createdAt: now,
    updatedAt: now,
    source,
    companionSources: Object.keys(companionSources).length > 0 ? companionSources : undefined,
  };

  return c.json({ script: createdDetail, manageToken }, 201);
});

scriptsRoutes.patch('/:id', async (c) => {
  const id = c.req.param('id');
  const token = c.req.header('x-manage-token')?.trim();
  if (!token) return c.json({ error: '缺少作者管理口令 (X-Manage-Token)' }, 401);

  await ensureSchema(c.env.DB);
  const row = await c.env.DB.prepare('SELECT * FROM scripts WHERE id = ?')
    .bind(id)
    .first<DbScriptRow>();
  if (!row) return c.json({ error: '脚本不存在' }, 404);
  if (!row.manage_token_hash) {
    return c.json({ error: '该旧版脚本未生成作者口令，请通过 /admin 后台管理。' }, 403);
  }
  if ((await sha256Hex(token)) !== row.manage_token_hash) {
    return c.json({ error: '作者管理口令不正确' }, 403);
  }

  const rawBody = await c.req.json().catch(() => null);
  const parsed = authorUpdateSchema.safeParse(rawBody);
  if (!parsed.success) {
    return c.json({ error: parsed.error.issues[0]?.message || '更新参数不合法' }, 400);
  }

  const record = rowToRecord(row);
  const nextTitle = parsed.data.title ?? row.title;
  const nextDesc = parsed.data.description ?? row.description;
  const now = new Date().toISOString();

  let source: string;
  let staticReport = record.staticReport;
  let aiAudit = record.aiAudit;
  let nextStatus = row.status;
  let nextByteSize = row.byte_size;

  const companionJsFiles: CompanionJsInput[] = [];
  const companionSources: Record<string, string> = {};
  for (const f of record.files ?? []) {
    if (f.role === 'companion_js' && f.r2Key) {
      const obj = await c.env.SCRIPTS_BUCKET.get(f.r2Key);
      if (obj) {
        const txt = await obj.text();
        companionJsFiles.push({ name: f.name, source: txt });
        companionSources[f.name] = txt;
      }
    }
  }

  if (parsed.data.source !== undefined) {
    // Ensure legacy scripts have a preserved v1 snapshot before overwriting r2_key
    const existingCountRow = await c.env.DB.prepare(
      'SELECT COUNT(*) as cnt, MAX(version_number) as max_v FROM script_versions WHERE script_id = ?',
    )
      .bind(id)
      .first<{ cnt: number; max_v: number | null }>();
    let nextVerNum = (existingCountRow?.max_v ?? 0) + 1;

    if (!existingCountRow || Number(existingCountRow.cnt) === 0) {
      const prevObj = await c.env.SCRIPTS_BUCKET.get(row.r2_key);
      if (prevObj) {
        const prevText = await prevObj.text();
        const v1Key = `scripts/${id}/versions/v1/${row.filename}`;
        await c.env.SCRIPTS_BUCKET.put(v1Key, prevText, {
          httpMetadata: { contentType: 'text/plain; charset=utf-8' },
        });
        await c.env.DB.prepare(
          `INSERT INTO script_versions (
            id, script_id, version_number, version_label, changelog, filename, r2_key, byte_size, risk_level, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
          .bind(
            crypto.randomUUID(),
            id,
            1,
            'v1.0',
            '初始上传版本',
            row.filename,
            v1Key,
            new TextEncoder().encode(prevText).byteLength,
            row.risk_level,
            row.created_at,
          )
          .run();
        nextVerNum = 2;
      }
    }

    source = parsed.data.source;
    await c.env.SCRIPTS_BUCKET.put(row.r2_key, source, {
      httpMetadata: { contentType: 'text/plain; charset=utf-8' },
      customMetadata: { scriptId: id, role: 'entry', filename: row.filename },
    });
    staticReport = scanScriptBundle(source, row.filename, companionJsFiles);
    aiAudit = await runWorkersAiAudit(c.env.AI, c.env.AI_MODEL, source, staticReport, companionJsFiles);
    nextStatus = aiAudit.verdict === 'safe' || aiAudit.verdict === 'privileged' ? 'published' : 'flagged';
    nextByteSize = new TextEncoder().encode(source).byteLength;

    const verKey = `scripts/${id}/versions/v${nextVerNum}/${row.filename}`;
    await c.env.SCRIPTS_BUCKET.put(verKey, source, {
      httpMetadata: { contentType: 'text/plain; charset=utf-8' },
    });
    const label = parsed.data.versionLabel || `v${nextVerNum}.0`;
    const changelog = parsed.data.changelog || '作者更新了脚本代码';
    await c.env.DB.prepare(
      `INSERT INTO script_versions (
        id, script_id, version_number, version_label, changelog, filename, r2_key, byte_size, risk_level, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        crypto.randomUUID(),
        id,
        nextVerNum,
        label,
        changelog,
        row.filename,
        verKey,
        nextByteSize,
        staticReport.riskLevel,
        now,
      )
      .run();
  } else {
    const obj = await c.env.SCRIPTS_BUCKET.get(row.r2_key);
    source = obj ? await obj.text() : '';
  }

  await c.env.DB.prepare(
    `UPDATE scripts
     SET title = ?, description = ?, byte_size = ?, status = ?, risk_level = ?,
         static_report_json = ?, ai_audit_json = ?, updated_at = ?
     WHERE id = ?`,
  )
    .bind(
      nextTitle,
      nextDesc,
      nextByteSize,
      nextStatus,
      staticReport.riskLevel,
      JSON.stringify(staticReport),
      aiAudit ? JSON.stringify(aiAudit) : null,
      now,
      id,
    )
    .run();

  const updated: ScriptDetail = {
    ...record,
    title: nextTitle,
    description: nextDesc,
    byteSize: nextByteSize,
    status: nextStatus,
    riskLevel: staticReport.riskLevel,
    staticReport,
    aiAudit,
    updatedAt: now,
    source,
    companionSources: Object.keys(companionSources).length > 0 ? companionSources : undefined,
  };
  return c.json({ script: updated });
});

scriptsRoutes.delete('/:id', async (c) => {
  const id = c.req.param('id');
  const token = c.req.header('x-manage-token')?.trim();
  if (!token) return c.json({ error: '缺少作者管理口令 (X-Manage-Token)' }, 401);

  await ensureSchema(c.env.DB);
  const row = await c.env.DB.prepare('SELECT * FROM scripts WHERE id = ?')
    .bind(id)
    .first<DbScriptRow>();
  if (!row) return c.json({ error: '脚本不存在' }, 404);
  if (!row.manage_token_hash) {
    return c.json({ error: '该旧版脚本未生成作者口令，请通过 /admin 后台删除。' }, 403);
  }
  if ((await sha256Hex(token)) !== row.manage_token_hash) {
    return c.json({ error: '作者管理口令不正确' }, 403);
  }

  await deleteScriptAndFiles(c.env, row);
  return c.json({ ok: true, deletedId: id });
});
