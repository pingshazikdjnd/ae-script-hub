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
  cleanupPendingVersionSnapshot,
  deleteBundleZipCache,
  ensureSchema,
  getBundleZipCacheKey,
  isUniqueConstraintError,
  rowToRecord,
  sanitizeFilename,
  UPLOAD_RATE_LIMIT,
  UPLOAD_RATE_WINDOW_SEC,
  type Bindings,
  type DbScriptRow,
} from '../db.ts';
import {
  checkAdminAuth,
  checkRateLimit,
  constantTimeEqual,
  generateManageToken,
  getClientIp,
  InvalidContentLengthError,
  PayloadTooLargeError,
  readJsonWithLimit,
  resolveExpectedTurnstileHostnames,
  sha256Hex,
  validateContentLengthHeader,
  verifyTurnstileToken,
} from '../security.ts';
import { createZipArchive } from '../zip.ts';

const SCRIPT_MAX_SOURCE_BYTES = 1024 * 1024;
const SCRIPTS_MAX_BODY_BYTES = 18 * 1024 * 1024;
const SCRIPT_PATCH_MAX_BODY_BYTES = 4 * 1024 * 1024;
const utf8Encoder = new TextEncoder();
const utf8ByteLength = (str: string) => utf8Encoder.encode(str).byteLength;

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
  source: z
    .string()
    .min(1, '脚本内容不能为空')
    .refine(
      (val) => val.length <= SCRIPT_MAX_SOURCE_BYTES && utf8ByteLength(val) <= SCRIPT_MAX_SOURCE_BYTES,
      '主脚本不能超过 1MB',
    ),
  companions: z.array(companionUploadSchema).max(10, '附属文件最多 10 个').optional().default([]),
  turnstileToken: z.string().max(2048).optional(),
});

const authorUpdateSchema = z.object({
  title: z.string().trim().min(1).max(120).optional(),
  description: z.string().trim().max(500).optional(),
  source: z
    .string()
    .min(1)
    .refine(
      (val) => val.length <= SCRIPT_MAX_SOURCE_BYTES && utf8ByteLength(val) <= SCRIPT_MAX_SOURCE_BYTES,
      '主脚本不能超过 1MB',
    )
    .optional(),
  versionLabel: z.string().trim().max(32).optional(),
  changelog: z.string().trim().max(400).optional(),
});
const SAFE_INLINE_ASSET_MIMES = new Set([
  'text/plain',
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
  'image/avif',
  'video/mp4',
  'video/webm',
  'video/quicktime',
  'video/ogg',
  'audio/mpeg',
  'audio/mp3',
  'audio/wav',
  'audio/ogg',
  'audio/mp4',
  'audio/aac',
  'audio/flac',
  'audio/webm',
]);
const DANGEROUS_INLINE_EXT_RE = /\.(html?|xhtml|svg|xml|js|mjs|cjs|jsx|jsxinc|es)$/i;
export const AUDITABLE_COMPANION_EXT_RE = /\.(js|mjs|cjs|jsx|jsxinc|es)$/i;
const BLOCKED_COMPANION_EXT_RE =
  /\.(jsxbin|py|pyw|sh|bash|zsh|ksh|csh|ps1|psm1|psd1|bat|cmd|vbs|vbe|wsf|wsh|hta|ts|mts|cts|rb|pl|php|exe|dll|so|dylib|msi|com|scr|pif|jar|wasm|command|app|reg|lnk)$/i;

export function isAuditableCompanionFile(
  f: BundleFileMeta,
): f is BundleFileMeta & { r2Key: string } {
  return Boolean(
    f.r2Key &&
      (f.role === 'companion_js' ||
        (f.role !== 'entry' && AUDITABLE_COMPANION_EXT_RE.test(f.name))),
  );
}

export function isMaliciousScript(
  row: Pick<DbScriptRow, 'risk_level'>,
  record: Pick<ScriptRecord, 'staticReport' | 'aiAudit'>,
): boolean {
  return (
    row.risk_level === 'critical' ||
    record.staticReport.classification === 'malicious' ||
    record.aiAudit?.verdict === 'malicious'
  );
}

async function syncCurrentVersionAuditVerdict(
  db: D1Database,
  scriptId: string,
  r2Key: string,
  riskLevel: ScriptRecord['riskLevel'],
  auditVerdict: string,
): Promise<void> {
  const matchingVer =
    (await db
      .prepare('SELECT id FROM script_versions WHERE script_id = ? AND r2_key = ? LIMIT 1')
      .bind(scriptId, r2Key)
      .first<{ id: string }>()) ??
    (r2Key.startsWith(`scripts/${scriptId}/bundle/`)
      ? await db
          .prepare(
            'SELECT id FROM script_versions WHERE script_id = ? AND version_number = 1 LIMIT 1',
          )
          .bind(scriptId)
          .first<{ id: string }>()
      : null);
  await db
    .prepare(
      `UPDATE script_versions
       SET risk_level = ?, audit_verdict = ?
       WHERE script_id = ? AND (id = ? OR r2_key = ?)`,
    )
    .bind(riskLevel, auditVerdict, scriptId, matchingVer?.id ?? '', r2Key)
    .run();
}

function detectBlockedCompanionPayload(bytes: Uint8Array): string | null {
  // Windows PE (MZ)
  if (bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a) {
    return 'Windows PE 可执行文件';
  }
  // ELF (\x7fELF)
  if (
    bytes.length >= 4 &&
    bytes[0] === 0x7f &&
    bytes[1] === 0x45 &&
    bytes[2] === 0x4c &&
    bytes[3] === 0x46
  ) {
    return 'ELF 可执行文件';
  }
  // Mach-O / Universal binary / Java class magic
  if (bytes.length >= 4) {
    const b0 = bytes[0];
    const b1 = bytes[1];
    const b2 = bytes[2];
    const b3 = bytes[3];
    const isMachO =
      (b0 === 0xfe && b1 === 0xed && b2 === 0xfa && (b3 === 0xce || b3 === 0xcf)) ||
      ((b0 === 0xce || b0 === 0xcf) && b1 === 0xfa && b2 === 0xed && b3 === 0xfe) ||
      (b0 === 0xca && b1 === 0xfe && b2 === 0xba && b3 === 0xbe);
    if (isMachO) {
      return 'Mach-O 二进制可执行文件';
    }
  }

  // Skip optional UTF-8 BOM
  let offset = 0;
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    offset = 3;
  }
  // Shebang (#!)
  if (bytes.length - offset >= 2 && bytes[offset] === 0x23 && bytes[offset + 1] === 0x21) {
    return '含 Shebang (#!) 的脚本文件';
  }

  // Skip optional ASCII whitespace before @JSXBIN@
  let wsOffset = offset;
  while (
    wsOffset < bytes.length &&
    (bytes[wsOffset] === 0x20 ||
      bytes[wsOffset] === 0x09 ||
      bytes[wsOffset] === 0x0a ||
      bytes[wsOffset] === 0x0d ||
      bytes[wsOffset] === 0x0b ||
      bytes[wsOffset] === 0x0c)
  ) {
    wsOffset++;
  }
  // @JSXBIN@ = 0x40 0x4a 0x53 0x58 0x42 0x49 0x4e 0x40
  if (
    bytes.length - wsOffset >= 8 &&
    bytes[wsOffset] === 0x40 &&
    bytes[wsOffset + 1] === 0x4a &&
    bytes[wsOffset + 2] === 0x53 &&
    bytes[wsOffset + 3] === 0x58 &&
    bytes[wsOffset + 4] === 0x42 &&
    bytes[wsOffset + 5] === 0x49 &&
    bytes[wsOffset + 6] === 0x4e &&
    bytes[wsOffset + 7] === 0x40
  ) {
    return '未审计的加密 JSXBIN 文件';
  }

  return null;
}

function resolveSafeAssetServeMeta(
  mimeType: string | undefined,
  filename: string,
): { inline: boolean; contentType: string } {
  const baseMime = (mimeType || '').split(';')[0].trim().toLowerCase();
  const normalizedMime = baseMime === 'image/jpg' ? 'image/jpeg' : baseMime;
  if (!DANGEROUS_INLINE_EXT_RE.test(filename) && SAFE_INLINE_ASSET_MIMES.has(normalizedMime)) {
    return {
      inline: true,
      contentType: normalizedMime === 'text/plain' ? 'text/plain; charset=utf-8' : normalizedMime,
    };
  }
  return {
    inline: false,
    contentType: 'application/octet-stream',
  };
}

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
    if (isAuditableCompanionFile(f)) {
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
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'; sandbox",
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
  if (isMaliciousScript(row, record)) {
    const adminAuth = await checkAdminAuth(c.req.raw, c.env);
    if (!adminAuth.ok) {
      return c.json({ error: '该脚本已被判定为高危恶意代码，已禁止公开下载' }, 403);
    }
  }

  const bundleFiles = record.files ?? [];
  const incrementDownloadCount = async () => {
    const incDl = c.env.DB.prepare('UPDATE scripts SET downloads_count = downloads_count + 1 WHERE id = ?')
      .bind(id)
      .run()
      .catch(() => {});
    try {
      c.executionCtx.waitUntil(incDl);
    } catch {
      await incDl;
    }
  };

  if (bundleFiles.length > 1) {
    const zipName = `${sanitizeFilename(row.title)}_bundle.zip`;
    const zipDisposition = `attachment; filename*=UTF-8''${encodeURIComponent(zipName)}`;
    const zipCacheKey = getBundleZipCacheKey(id, row.r2_key);

    const cachedZip = await c.env.SCRIPTS_BUCKET.get(zipCacheKey);
    if (cachedZip) {
      await incrementDownloadCount();
      return new Response(cachedZip.body, {
        headers: {
          'Content-Type': 'application/zip',
          'X-Content-Type-Options': 'nosniff',
          'Content-Security-Policy': "default-src 'none'; sandbox",
          'Content-Disposition': zipDisposition,
        },
      });
    }

    const entries: { name: string; data: Uint8Array }[] = [];
    let hasEntryFile = false;
    let missingAnyFile = false;
    for (const f of bundleFiles) {
      const key = f.r2Key || row.r2_key;
      const obj = await c.env.SCRIPTS_BUCKET.get(key);
      if (obj) {
        if (f.role === 'entry') hasEntryFile = true;
        entries.push({ name: f.name, data: new Uint8Array(await obj.arrayBuffer()) });
      } else {
        missingAnyFile = true;
      }
    }
    if (entries.length === 0 || (bundleFiles.some((f) => f.role === 'entry') && !hasEntryFile)) {
      return c.json({ error: 'R2 脚本文件丢失' }, 404);
    }

    await incrementDownloadCount();
    const zipBytes = createZipArchive(entries);
    if (!missingAnyFile) {
      await c.env.SCRIPTS_BUCKET.put(zipCacheKey, zipBytes, {
        httpMetadata: { contentType: 'application/zip' },
        customMetadata: { scriptId: id, r2Key: row.r2_key },
      }).catch(() => {});
    }

    return new Response(zipBytes, {
      headers: {
        'Content-Type': 'application/zip',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'; sandbox",
        'Content-Disposition': zipDisposition,
      },
    });
  }

  const obj = await c.env.SCRIPTS_BUCKET.get(row.r2_key);
  if (!obj) return c.json({ error: 'R2 脚本文件丢失' }, 404);

  await incrementDownloadCount();
  return new Response(obj.body, {
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; sandbox",
      'Content-Disposition': `attachment; filename*=UTF-8''${encodeURIComponent(row.filename)}`,
    },
  });
});

scriptsRoutes.get('/:id/files/:filename', async (c) => {
  const id = c.req.param('id');
  let requestedName: string;
  try {
    requestedName = decodeURIComponent(c.req.param('filename'));
  } catch {
    return c.json({ error: '文件名编码不合法' }, 400);
  }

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

  const requiresMaliciousGate =
    (target.role === 'entry' || isAuditableCompanionFile(target)) &&
    isMaliciousScript(row, record);
  if (requiresMaliciousGate) {
    const adminAuth = await checkAdminAuth(c.req.raw, c.env);
    if (!adminAuth.ok) {
      return c.json({ error: '该脚本已被判定为高危恶意代码，已禁止公开下载' }, 403);
    }
  }

  const obj = await c.env.SCRIPTS_BUCKET.get(target.r2Key);
  if (!obj) return c.json({ error: 'R2 附件对象丢失' }, 404);

  const safeMeta = resolveSafeAssetServeMeta(target.mimeType, target.name);
  const headers: Record<string, string> = {
    'Content-Type': safeMeta.contentType,
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'none'; sandbox",
    'Cache-Control': requiresMaliciousGate ? 'private, no-store' : 'public, max-age=3600',
  };
  if (!safeMeta.inline) {
    headers['Content-Disposition'] = `attachment; filename*=UTF-8''${encodeURIComponent(target.name)}`;
  }

  return new Response(obj.body, { headers });
});

scriptsRoutes.post('/:id/reaudit', async (c) => {
  const id = c.req.param('id');
  await ensureSchema(c.env.DB);

  const adminAuth = await checkAdminAuth(c.req.raw, c.env);
  const manageToken = c.req.header('x-manage-token')?.trim();
  if (!adminAuth.ok && !manageToken) {
    return c.json({ error: '未授权：需要管理员权限或作者管理口令 (X-Manage-Token)' }, 401);
  }

  const ip = getClientIp(c.req.raw);
  if (!adminAuth.ok) {
    const rl = await checkRateLimit(c.env.DB, ip, 'reaudit', 12, 600);
    if (!rl.allowed) {
      return c.json(
        { error: `重审操作过于频繁，请 ${rl.retryAfterSec} 秒后再试。` },
        429,
        { 'Retry-After': String(rl.retryAfterSec) },
      );
    }
  }

  const row = await c.env.DB.prepare('SELECT * FROM scripts WHERE id = ?')
    .bind(id)
    .first<DbScriptRow>();
  if (!row) return c.json({ error: '脚本不存在' }, 404);

  if (!adminAuth.ok) {
    if (!row.manage_token_hash) {
      return c.json({ error: '该旧版脚本未生成作者口令，请通过 /admin 后台管理。' }, 403);
    }
    if (!(await constantTimeEqual(await sha256Hex(manageToken!), row.manage_token_hash))) {
      return c.json({ error: '作者管理口令不正确' }, 403);
    }
    if (row.status === 'rejected') {
      return c.json({ error: '脚本已被管理员下架，无法操作' }, 403);
    }
  }

  const record = rowToRecord(row);
  const entryObj = await c.env.SCRIPTS_BUCKET.get(row.r2_key);
  if (!entryObj) return c.json({ error: 'R2 源文件丢失' }, 404);
  const source = await entryObj.text();

  const companionJsFiles: CompanionJsInput[] = [];
  const companionSources: Record<string, string> = {};
  for (const f of record.files ?? []) {
    if (isAuditableCompanionFile(f)) {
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
  const computedStatus: ScriptStatus =
    aiAudit.verdict === 'safe' || aiAudit.verdict === 'privileged' ? 'published' : 'flagged';
  const nextTags = aiAudit.tags.length > 0 ? aiAudit.tags : record.tags;
  const now = new Date().toISOString();

  if (adminAuth.ok) {
    const updateRes = await c.env.DB.prepare(
      `UPDATE scripts
       SET status = CASE WHEN status = 'rejected' THEN 'rejected' ELSE ? END,
           risk_level = ?, static_report_json = ?, ai_audit_json = ?, tags_json = ?, updated_at = ?
       WHERE id = ? AND r2_key = ?`,
    )
      .bind(
        computedStatus,
        staticReport.riskLevel,
        JSON.stringify(staticReport),
        JSON.stringify(aiAudit),
        JSON.stringify(nextTags),
        now,
        id,
        row.r2_key,
      )
      .run();
    if (Number(updateRes.meta?.changes ?? 0) === 0) {
      const latestRow = await c.env.DB.prepare('SELECT id, r2_key FROM scripts WHERE id = ?')
        .bind(id)
        .first<{ id: string; r2_key: string }>();
      if (!latestRow) {
        return c.json({ error: '脚本不存在' }, 404);
      }
      return c.json({ error: '审计期间脚本已更新，请刷新后重试' }, 409);
    }
    const persistedRow = await c.env.DB.prepare('SELECT * FROM scripts WHERE id = ?')
      .bind(id)
      .first<DbScriptRow>();
    if (!persistedRow) return c.json({ error: '脚本不存在' }, 404);
    if (persistedRow.r2_key !== row.r2_key) {
      return c.json({ error: '审计期间脚本已更新，请刷新后重试' }, 409);
    }
    await syncCurrentVersionAuditVerdict(
      c.env.DB,
      id,
      row.r2_key,
      staticReport.riskLevel,
      aiAudit.verdict,
    );
    const persistedRecord = rowToRecord(persistedRow);
    const updated: ScriptDetail = {
      ...persistedRecord,
      source,
      companionSources: Object.keys(companionSources).length > 0 ? companionSources : undefined,
    };
    return c.json({ script: updated });
  }

  const updateRes = await c.env.DB.prepare(
    `UPDATE scripts
     SET status = ?, risk_level = ?, static_report_json = ?, ai_audit_json = ?, tags_json = ?, updated_at = ?
     WHERE id = ? AND status != 'rejected' AND r2_key = ?`,
  )
    .bind(
      computedStatus,
      staticReport.riskLevel,
      JSON.stringify(staticReport),
      JSON.stringify(aiAudit),
      JSON.stringify(nextTags),
      now,
      id,
      row.r2_key,
    )
    .run();
  if (Number(updateRes.meta?.changes ?? 0) === 0) {
    const latestRow = await c.env.DB.prepare('SELECT status, r2_key FROM scripts WHERE id = ?')
      .bind(id)
      .first<{ status: string; r2_key: string }>();
    if (!latestRow) {
      return c.json({ error: '脚本不存在' }, 404);
    }
    if (latestRow.status === 'rejected') {
      return c.json({ error: '脚本已被管理员下架，无法操作' }, 403);
    }
    if (latestRow.r2_key !== row.r2_key) {
      return c.json({ error: '审计期间脚本已更新，请刷新后重试' }, 409);
    }
    return c.json({ error: '脚本状态已变更，请刷新后重试' }, 409);
  }

  await syncCurrentVersionAuditVerdict(
    c.env.DB,
    id,
    row.r2_key,
    staticReport.riskLevel,
    aiAudit.verdict,
  );

  const updated: ScriptDetail = {
    ...record,
    status: computedStatus,
    riskLevel: staticReport.riskLevel,
    staticReport,
    aiAudit,
    tags: nextTags,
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

  try {
    validateContentLengthHeader(c.req.raw, SCRIPTS_MAX_BODY_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return c.json({ error: '请求体过大，脚本包上传上限为 18MB' }, 413);
    }
    if (err instanceof InvalidContentLengthError) {
      return c.json({ error: 'Content-Length 请求头格式不合法' }, 400);
    }
    throw err;
  }

  if (c.env.TURNSTILE_SITE_KEY?.trim() && !c.env.TURNSTILE_SECRET_KEY?.trim()) {
    return c.json({ error: '服务器人机验证配置不完整（缺少 TURNSTILE_SECRET_KEY），已暂停公开提交。' }, 503);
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

  let rawBody: unknown;
  try {
    rawBody = await readJsonWithLimit(c.req.raw, SCRIPTS_MAX_BODY_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return c.json({ error: '请求体过大，脚本包上传上限为 18MB' }, 413);
    }
    if (err instanceof InvalidContentLengthError) {
      return c.json({ error: 'Content-Length 请求头格式不合法' }, 400);
    }
    throw err;
  }
  const parsed = uploadSchema.safeParse(rawBody);
  if (!parsed.success) {
    return c.json({ error: parsed.error.issues[0]?.message || '请求参数不合法' }, 400);
  }

  const { title, description, author, source, companions, turnstileToken } = parsed.data;
  const tsCheck = await verifyTurnstileToken(c.env.TURNSTILE_SECRET_KEY, turnstileToken, ip, {
    siteKey: c.env.TURNSTILE_SITE_KEY,
    ...resolveExpectedTurnstileHostnames(c.req.url, c.env.TURNSTILE_ALLOWED_HOSTNAMES),
  });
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
  const pendingR2Writes: Array<{
    key: string;
    body: string | Uint8Array;
    options: R2PutOptions;
  }> = [
    {
      key: entryR2Key,
      body: source,
      options: {
        httpMetadata: { contentType: 'text/plain; charset=utf-8' },
        customMetadata: { scriptId: id, role: 'entry', filename },
      },
    },
  ];

  const usedNames = new Set<string>([filename.toLowerCase()]);
  for (const comp of companions) {
    const safeName = sanitizeFilename(comp.name, false);
    if (BLOCKED_COMPANION_EXT_RE.test(safeName) || BLOCKED_COMPANION_EXT_RE.test(comp.name.trim())) {
      return c.json({ error: `不允许上传可执行或未审计脚本类型的附属文件: ${safeName}` }, 400);
    }
    const nameKey = safeName.toLowerCase();
    if (usedNames.has(nameKey)) continue;
    usedNames.add(nameKey);

    const isJs = AUDITABLE_COMPANION_EXT_RE.test(safeName);
    const compKey = `scripts/${id}/bundle/${safeName}`;
    let bytes: Uint8Array;
    try {
      bytes = comp.encoding === 'base64' ? base64ToUint8Array(comp.content) : encoder.encode(comp.content);
    } catch {
      return c.json({ error: `附属文件 ${safeName} Base64 编码不合法` }, 400);
    }

    if (!isJs) {
      const blockedPayload = detectBlockedCompanionPayload(bytes);
      if (blockedPayload) {
        return c.json(
          { error: `附属文件 ${safeName} 包含不允许的内容特征（${blockedPayload}），已拒绝上传` },
          400,
        );
      }
    }

    totalBundleBytes += bytes.byteLength;
    if (totalBundleBytes > 12 * 1024 * 1024) {
      return c.json({ error: '脚本包总大小不能超过 12MB' }, 400);
    }

    const assetMeta = resolveSafeAssetServeMeta(comp.mimeType, safeName);
    const safeMime = isJs
      ? 'text/javascript; charset=utf-8'
      : assetMeta.inline
        ? assetMeta.contentType
        : 'application/octet-stream';

    pendingR2Writes.push({
      key: compKey,
      body: bytes,
      options: {
        httpMetadata: { contentType: safeMime },
        customMetadata: { scriptId: id, role: isJs ? 'companion_js' : 'asset', filename: safeName },
      },
    });

    bundleFiles.push({
      name: safeName,
      role: isJs ? 'companion_js' : 'asset',
      mimeType: safeMime,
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

  const v1Id = crypto.randomUUID();
  const v1Key = `scripts/${id}/versions/${v1Id}/${filename}`;
  const writtenKeys: string[] = [];
  let dbAttempted = false;

  try {
    for (const item of pendingR2Writes) {
      await c.env.SCRIPTS_BUCKET.put(item.key, item.body, item.options);
      writtenKeys.push(item.key);
    }
    await c.env.SCRIPTS_BUCKET.put(v1Key, source, {
      httpMetadata: { contentType: 'text/plain; charset=utf-8' },
    });
    writtenKeys.push(v1Key);

    dbAttempted = true;
    await c.env.DB.batch([
      c.env.DB.prepare(
        `INSERT INTO scripts (
          id, title, description, author, filename, r2_key, byte_size,
          tags_json, status, risk_level, static_report_json, ai_audit_json, files_json,
          manage_token_hash, has_script_ui, has_comp_preview, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).bind(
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
      ),
      c.env.DB.prepare(
        `INSERT INTO script_versions (
          id, script_id, version_number, version_label, changelog, filename, r2_key, byte_size, risk_level, audit_verdict, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).bind(
        v1Id,
        id,
        1,
        'v1.0',
        '首次发布',
        filename,
        v1Key,
        entryBytes,
        staticReport.riskLevel,
        staticReport.classification,
        now,
      ),
    ]);
  } catch (err) {
    if (!dbAttempted) {
      await Promise.all(writtenKeys.map((k) => c.env.SCRIPTS_BUCKET.delete(k).catch(() => {})));
    } else {
      let versionRowClean = false;
      try {
        const delVer = await c.env.DB.prepare('DELETE FROM script_versions WHERE script_id = ?')
          .bind(id)
          .run();
        if ((delVer as { success?: unknown } | null | undefined)?.success !== false) {
          versionRowClean = true;
        }
      } catch {
        versionRowClean = false;
      }

      let scriptRowAbsent = false;
      try {
        const delScript = await c.env.DB.prepare('DELETE FROM scripts WHERE id = ?')
          .bind(id)
          .run();
        if ((delScript as { success?: unknown } | null | undefined)?.success !== false) {
          scriptRowAbsent = true;
        }
      } catch {
        try {
          const existing = await c.env.DB.prepare('SELECT id FROM scripts WHERE id = ?')
            .bind(id)
            .first<{ id: string }>();
          scriptRowAbsent = !existing;
        } catch {
          scriptRowAbsent = false;
        }
      }

      if (scriptRowAbsent) {
        const keysToDelete = versionRowClean
          ? writtenKeys
          : writtenKeys.filter((k) => k !== v1Key);
        await Promise.all(keysToDelete.map((k) => c.env.SCRIPTS_BUCKET.delete(k).catch(() => {})));
      }
    }
    throw err;
  }

  const auditTask = (async () => {
    try {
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
         SET status = ?, ai_audit_json = ?, tags_json = ?,
             description = CASE WHEN description = '' THEN ? ELSE description END,
             updated_at = ?
         WHERE id = ? AND status = 'auditing' AND r2_key = ?`,
      )
        .bind(
          nextStatus,
          JSON.stringify(aiAudit),
          JSON.stringify(mergedTags),
          finalDescription,
          new Date().toISOString(),
          id,
          entryR2Key,
        )
        .run();

      await c.env.DB.prepare(
        `UPDATE script_versions
         SET audit_verdict = ?
         WHERE script_id = ? AND (id = ? OR r2_key = ?)`,
      )
        .bind(aiAudit.verdict, id, v1Id, v1Key)
        .run();
    } catch (err) {
      console.error(`[auditTask] failed for script ${id}:`, err);
    }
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
  try {
    validateContentLengthHeader(c.req.raw, SCRIPT_PATCH_MAX_BODY_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return c.json({ error: '请求体过大，更新内容不能超过 4MB' }, 413);
    }
    if (err instanceof InvalidContentLengthError) {
      return c.json({ error: 'Content-Length 请求头格式不合法' }, 400);
    }
    throw err;
  }

  const id = c.req.param('id');
  await ensureSchema(c.env.DB);
  const ip = getClientIp(c.req.raw);
  const rl = await checkRateLimit(c.env.DB, ip, 'script_update', 12, 600);
  if (!rl.allowed) {
    return c.json(
      { error: `更新脚本过于频繁，请 ${rl.retryAfterSec} 秒后再试。` },
      429,
      { 'Retry-After': String(rl.retryAfterSec) },
    );
  }

  const token = c.req.header('x-manage-token')?.trim();
  if (!token) return c.json({ error: '缺少作者管理口令 (X-Manage-Token)' }, 401);

  const row = await c.env.DB.prepare('SELECT * FROM scripts WHERE id = ?')
    .bind(id)
    .first<DbScriptRow>();
  if (!row) return c.json({ error: '脚本不存在' }, 404);
  if (!row.manage_token_hash) {
    return c.json({ error: '该旧版脚本未生成作者口令，请通过 /admin 后台管理。' }, 403);
  }
  if (!(await constantTimeEqual(await sha256Hex(token), row.manage_token_hash))) {
    return c.json({ error: '作者管理口令不正确' }, 403);
  }
  if (row.status === 'rejected') {
    return c.json({ error: '脚本已被管理员下架，无法操作' }, 403);
  }

  let rawBody: unknown;
  try {
    rawBody = await readJsonWithLimit(c.req.raw, SCRIPT_PATCH_MAX_BODY_BYTES);
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return c.json({ error: '请求体过大，更新内容不能超过 4MB' }, 413);
    }
    if (err instanceof InvalidContentLengthError) {
      return c.json({ error: 'Content-Length 请求头格式不合法' }, 400);
    }
    throw err;
  }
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
  let nextR2Key = row.r2_key;
  let nextFiles = record.files ?? [];
  let nextHasScriptUI = Boolean(row.has_script_ui);
  let nextHasCompPreview = Boolean(row.has_comp_preview);

  const companionJsFiles: CompanionJsInput[] = [];
  const companionSources: Record<string, string> = {};
  let companionsBytes = 0;

  let createdVersionId: string | null = null;
  let createdVersionKey: string | null = null;
  let assignedVerNum: number | null = null;

  if (parsed.data.source !== undefined) {
    for (const f of record.files ?? []) {
      if (f.role !== 'entry') {
        companionsBytes += Number(f.byteSize || 0);
      }
      if (isAuditableCompanionFile(f)) {
        const obj = await c.env.SCRIPTS_BUCKET.get(f.r2Key);
        if (obj) {
          const txt = await obj.text();
          companionJsFiles.push({ name: f.name, source: txt });
          companionSources[f.name] = txt;
        }
      }
    }
    // Ensure legacy scripts have a preserved v1 snapshot before switching r2_key
    const existingCountRow = await c.env.DB.prepare(
      'SELECT COUNT(*) as cnt FROM script_versions WHERE script_id = ?',
    )
      .bind(id)
      .first<{ cnt: number }>();

    if (!existingCountRow || Number(existingCountRow.cnt) === 0) {
      const prevObj = await c.env.SCRIPTS_BUCKET.get(row.r2_key);
      if (prevObj) {
        const prevText = await prevObj.text();
        const v1Id = crypto.randomUUID();
        const v1Key = `scripts/${id}/versions/${v1Id}/${row.filename}`;
        await c.env.SCRIPTS_BUCKET.put(v1Key, prevText, {
          httpMetadata: { contentType: 'text/plain; charset=utf-8' },
        });
        try {
          await c.env.DB.prepare(
            `INSERT INTO script_versions (
              id, script_id, version_number, version_label, changelog, filename, r2_key, byte_size, risk_level, audit_verdict, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
            .bind(
              v1Id,
              id,
              1,
              'v1.0',
              '初始上传版本',
              row.filename,
              v1Key,
              new TextEncoder().encode(prevText).byteLength,
              row.risk_level,
              record.aiAudit?.verdict || record.staticReport.classification,
              row.created_at,
            )
            .run();
        } catch (err) {
          await cleanupPendingVersionSnapshot(c.env, v1Id, v1Key, id);
          if (!isUniqueConstraintError(err)) throw err;
        }
      }
    }

    // 1. Scan & AI audit BEFORE writing immutable version object or updating D1
    source = parsed.data.source;
    staticReport = scanScriptBundle(source, row.filename, companionJsFiles);
    aiAudit = await runWorkersAiAudit(c.env.AI, c.env.AI_MODEL, source, staticReport, companionJsFiles);
    nextStatus = aiAudit.verdict === 'safe' || aiAudit.verdict === 'privileged' ? 'published' : 'flagged';
    const entryBytes = new TextEncoder().encode(source).byteLength;
    nextByteSize = entryBytes + companionsBytes;
    nextHasScriptUI = staticReport.stats.hasScriptUI;
    nextHasCompPreview = staticReport.stats.hasCompOps;

    // 2. Write immutable R2 object keyed by unique versionId (never overwrite row.r2_key in place)
    const nextVerId = crypto.randomUUID();
    const verKey = `scripts/${id}/versions/${nextVerId}/${row.filename}`;
    await c.env.SCRIPTS_BUCKET.put(verKey, source, {
      httpMetadata: { contentType: 'text/plain; charset=utf-8' },
      customMetadata: { scriptId: id, role: 'entry', filename: row.filename, versionId: nextVerId },
    });
    createdVersionId = nextVerId;
    createdVersionKey = verKey;

    // 3. Insert script_versions row with retry on unique (script_id, version_number) conflict
    try {
      for (let attempt = 0; attempt < 3; attempt++) {
        const maxRow = await c.env.DB.prepare(
          'SELECT MAX(version_number) as max_v FROM script_versions WHERE script_id = ?',
        )
          .bind(id)
          .first<{ max_v: number | null }>();
        const candidateVerNum = (maxRow?.max_v ?? 0) + 1;
        const label = parsed.data.versionLabel || `v${candidateVerNum}.0`;
        const changelog = parsed.data.changelog || '作者更新了脚本代码';
        try {
          await c.env.DB.prepare(
            `INSERT INTO script_versions (
              id, script_id, version_number, version_label, changelog, filename, r2_key, byte_size, risk_level, audit_verdict, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
            .bind(
              nextVerId,
              id,
              candidateVerNum,
              label,
              changelog,
              row.filename,
              verKey,
              entryBytes,
              staticReport.riskLevel,
              aiAudit?.verdict || staticReport.classification,
              now,
            )
            .run();
          assignedVerNum = candidateVerNum;
          break;
        } catch (err) {
          if (isUniqueConstraintError(err) && attempt < 2) {
            continue;
          }
          throw err;
        }
      }
    } catch (err) {
      await cleanupPendingVersionSnapshot(c.env, createdVersionId, createdVersionKey, id);
      throw err;
    }

    nextR2Key = verKey;
    let updatedEntry = false;
    nextFiles = nextFiles.map((f) => {
      if (f.role === 'entry') {
        updatedEntry = true;
        return { ...f, byteSize: entryBytes, r2Key: verKey };
      }
      return f;
    });
    if (!updatedEntry) {
      nextFiles = [
        {
          name: row.filename,
          role: 'entry',
          mimeType: 'text/plain; charset=utf-8',
          byteSize: entryBytes,
          r2Key: verKey,
        },
        ...nextFiles,
      ];
    }
  }

  let updateResult: D1Result;
  try {
    if (assignedVerNum !== null) {
      updateResult = await c.env.DB.prepare(
        `UPDATE scripts
         SET title = COALESCE(?, title), description = COALESCE(?, description),
             r2_key = ?, byte_size = ?, status = ?, risk_level = ?,
             static_report_json = ?, ai_audit_json = ?, files_json = ?,
             has_script_ui = ?, has_comp_preview = ?, updated_at = ?
         WHERE id = ? AND status != 'rejected' AND (SELECT MAX(version_number) FROM script_versions WHERE script_id = ?) = ?`,
      )
        .bind(
          parsed.data.title ?? null,
          parsed.data.description ?? null,
          nextR2Key,
          nextByteSize,
          nextStatus,
          staticReport.riskLevel,
          JSON.stringify(staticReport),
          aiAudit ? JSON.stringify(aiAudit) : null,
          JSON.stringify(nextFiles),
          nextHasScriptUI ? 1 : 0,
          nextHasCompPreview ? 1 : 0,
          now,
          id,
          id,
          assignedVerNum,
        )
        .run();
    } else {
      updateResult = await c.env.DB.prepare(
        `UPDATE scripts
         SET title = COALESCE(?, title),
             description = COALESCE(?, description),
             updated_at = ?
         WHERE id = ? AND status != 'rejected'`,
      )
        .bind(parsed.data.title ?? null, parsed.data.description ?? null, now, id)
        .run();
    }
  } catch (err) {
    if (createdVersionId && createdVersionKey) {
      await cleanupPendingVersionSnapshot(c.env, createdVersionId, createdVersionKey, id);
    }
    throw err;
  }

  if (Number(updateResult.meta?.changes ?? 0) === 0) {
    await cleanupPendingVersionSnapshot(c.env, createdVersionId, createdVersionKey, id);
    const latestRow = await c.env.DB.prepare('SELECT status FROM scripts WHERE id = ?')
      .bind(id)
      .first<{ status: string }>();
    if (!latestRow) {
      return c.json({ error: '脚本不存在' }, 404);
    }
    if (latestRow.status === 'rejected') {
      return c.json({ error: '脚本已被管理员下架，无法操作' }, 403);
    }
    return c.json({ error: '检测到并发版本更新，当前已有更新版本生效，请刷新后重试。' }, 409);
  }

  if (parsed.data.source === undefined) {
    const freshRow = await c.env.DB.prepare('SELECT * FROM scripts WHERE id = ?')
      .bind(id)
      .first<DbScriptRow>();
    if (!freshRow) {
      return c.json({ error: '脚本不存在' }, 404);
    }
    const freshRecord = rowToRecord(freshRow);
    const freshObj = await c.env.SCRIPTS_BUCKET.get(freshRow.r2_key);
    const freshSource = freshObj ? await freshObj.text() : '';
    const freshCompanionSources: Record<string, string> = {};
    for (const f of freshRecord.files ?? []) {
      if (isAuditableCompanionFile(f)) {
        const compObj = await c.env.SCRIPTS_BUCKET.get(f.r2Key);
        if (compObj) freshCompanionSources[f.name] = await compObj.text();
      }
    }
    const updated: ScriptDetail = {
      ...freshRecord,
      source: freshSource,
      companionSources:
        Object.keys(freshCompanionSources).length > 0 ? freshCompanionSources : undefined,
    };
    return c.json({ script: updated });
  }

  await deleteBundleZipCache(c.env.SCRIPTS_BUCKET, id, row.r2_key);

  const persistedMeta = await c.env.DB.prepare('SELECT title, description FROM scripts WHERE id = ?')
    .bind(id)
    .first<{ title: string; description: string }>();

  const updated: ScriptDetail = {
    ...record,
    title: persistedMeta?.title ?? nextTitle,
    description: persistedMeta?.description ?? nextDesc,
    byteSize: nextByteSize,
    status: nextStatus,
    riskLevel: staticReport.riskLevel,
    staticReport,
    aiAudit,
    files: nextFiles,
    hasScriptUI: nextHasScriptUI,
    hasCompPreview: nextHasCompPreview,
    updatedAt: now,
    source: source!,
    companionSources: Object.keys(companionSources).length > 0 ? companionSources : undefined,
  };
  return c.json({ script: updated });
});

scriptsRoutes.delete('/:id', async (c) => {
  const id = c.req.param('id');
  await ensureSchema(c.env.DB);
  const ip = getClientIp(c.req.raw);
  const rl = await checkRateLimit(c.env.DB, ip, 'script_delete', 15, 600);
  if (!rl.allowed) {
    return c.json(
      { error: `删除脚本过于频繁，请 ${rl.retryAfterSec} 秒后再试。` },
      429,
      { 'Retry-After': String(rl.retryAfterSec) },
    );
  }

  const token = c.req.header('x-manage-token')?.trim();
  if (!token) return c.json({ error: '缺少作者管理口令 (X-Manage-Token)' }, 401);

  const row = await c.env.DB.prepare('SELECT * FROM scripts WHERE id = ?')
    .bind(id)
    .first<DbScriptRow>();
  if (!row) return c.json({ error: '脚本不存在' }, 404);
  if (!row.manage_token_hash) {
    return c.json({ error: '该旧版脚本未生成作者口令，请通过 /admin 后台删除。' }, 403);
  }
  if (!(await constantTimeEqual(await sha256Hex(token), row.manage_token_hash))) {
    return c.json({ error: '作者管理口令不正确' }, 403);
  }
  if (row.status === 'rejected') {
    return c.json({ error: '该脚本已被管理员拦截，仅管理员可清理' }, 403);
  }

  const record = rowToRecord(row);
  const keys = new Set<string>([row.r2_key, `scripts/${row.id}/bundle/${row.filename}`]);
  for (const f of record.files ?? []) {
    if (f.r2Key) keys.add(f.r2Key);
  }
  try {
    const { results } = await c.env.DB.prepare('SELECT r2_key FROM script_versions WHERE script_id = ?')
      .bind(row.id)
      .all<{ r2_key: string }>();
    for (const v of results ?? []) {
      if (v.r2_key) keys.add(v.r2_key);
    }
  } catch {
    // Non-fatal if versions table empty
  }

  const batchResults = await c.env.DB.batch([
    c.env.DB.prepare(
      `DELETE FROM script_versions
       WHERE script_id = ?
         AND EXISTS (SELECT 1 FROM scripts WHERE id = ? AND status != 'rejected')`,
    ).bind(id, id),
    c.env.DB.prepare(
      `DELETE FROM script_feedback
       WHERE script_id = ?
         AND EXISTS (SELECT 1 FROM scripts WHERE id = ? AND status != 'rejected')`,
    ).bind(id, id),
    c.env.DB.prepare(`DELETE FROM scripts WHERE id = ? AND status != 'rejected'`).bind(id),
  ]);
  for (const r of batchResults) {
    if ((r as { success?: unknown } | null | undefined)?.success === false) {
      throw new Error(`Failed to delete script ${id} records from D1`);
    }
  }
  const delScript = batchResults[2];
  if (Number(delScript?.meta?.changes ?? 0) === 0) {
    const latest = await c.env.DB.prepare('SELECT status FROM scripts WHERE id = ?')
      .bind(id)
      .first<{ status: string }>();
    if (!latest) return c.json({ error: '脚本不存在' }, 404);
    if (latest.status === 'rejected') {
      return c.json({ error: '该脚本已被管理员拦截，仅管理员可清理' }, 403);
    }
    return c.json({ error: '脚本状态已变更，请刷新后重试' }, 409);
  }

  await deleteBundleZipCache(c.env.SCRIPTS_BUCKET, row.id, row.r2_key);
  await Promise.all(
    Array.from(keys).map((k) => c.env.SCRIPTS_BUCKET.delete(k).catch(() => {})),
  );
  return c.json({ ok: true, deletedId: id });
});
