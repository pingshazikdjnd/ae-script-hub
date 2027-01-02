import { Hono } from 'hono';
import { scanScriptBundle, type CompanionJsInput } from '../../shared/static-scanner.ts';
import { SAMPLE_SCRIPTS } from '../../shared/sample-scripts.ts';
import type { ScriptDetail, ScriptStatus, ScriptVersionRecord } from '../../shared/types.ts';
import { runWorkersAiAudit } from '../ai-auditor.ts';
import {
  cleanupPendingVersionSnapshot,
  deleteBundleZipCache,
  ensureSchema,
  isUniqueConstraintError,
  rowToRecord,
  versionRowToRecord,
  type Bindings,
  type DbScriptRow,
  type DbScriptVersionRow,
} from '../db.ts';
import { checkAdminAuth, checkRateLimit, constantTimeEqual, getClientIp, sha256Hex } from '../security.ts';
import { isAuditableCompanionFile, isMaliciousScript } from './scripts.ts';

export const versionsRoutes = new Hono<{ Bindings: Bindings }>();

versionsRoutes.get('/:id/versions', async (c) => {
  const id = c.req.param('id');
  const sample = SAMPLE_SCRIPTS.find((s) => s.id === id);
  if (sample) {
    const v1: ScriptVersionRecord = {
      id: `${sample.id}-v1`,
      scriptId: sample.id,
      versionNumber: 1,
      versionLabel: 'v1.0',
      changelog: '内置官方示例初始版本',
      filename: sample.filename,
      byteSize: sample.byteSize,
      riskLevel: sample.riskLevel,
      createdAt: sample.createdAt,
      isCurrent: true,
    };
    return c.json({ versions: [v1] });
  }

  await ensureSchema(c.env.DB);
  const row = await c.env.DB.prepare('SELECT * FROM scripts WHERE id = ?')
    .bind(id)
    .first<DbScriptRow>();
  if (!row || row.status === 'rejected') {
    return c.json({ error: '脚本不存在或已被下架' }, 404);
  }

  const { results } = await c.env.DB.prepare(
    `SELECT * FROM script_versions WHERE script_id = ? ORDER BY version_number DESC LIMIT 50`,
  )
    .bind(id)
    .all<DbScriptVersionRow>();

  const rows = results ?? [];
  if (rows.length === 0) {
    // Graceful fallback for scripts uploaded prior to migration 0005
    const synthetic: ScriptVersionRecord = {
      id: 'current',
      scriptId: id,
      versionNumber: 1,
      versionLabel: 'v1',
      changelog: '初始上传版本',
      filename: row.filename,
      byteSize: row.byte_size,
      riskLevel: row.risk_level,
      createdAt: row.created_at,
      isCurrent: true,
    };
    return c.json({ versions: [synthetic] });
  }

  const hasExactMatch = rows.some((r) => r.r2_key === row.r2_key);
  const versions = rows.map((r, idx) =>
    versionRowToRecord(r, hasExactMatch ? r.r2_key === row.r2_key : idx === 0),
  );
  return c.json({ versions });
});

versionsRoutes.get('/:id/versions/:versionId/source', async (c) => {
  const id = c.req.param('id');
  const versionId = c.req.param('versionId');

  const sample = SAMPLE_SCRIPTS.find((s) => s.id === id);
  if (sample) {
    return c.json({ versionId, source: sample.source });
  }

  await ensureSchema(c.env.DB);
  const scriptRow = await c.env.DB.prepare('SELECT * FROM scripts WHERE id = ?')
    .bind(id)
    .first<DbScriptRow>();
  if (!scriptRow || scriptRow.status === 'rejected') {
    return c.json({ error: '脚本不存在' }, 404);
  }

  if (versionId === 'current') {
    const obj = await c.env.SCRIPTS_BUCKET.get(scriptRow.r2_key);
    return c.json({ versionId, source: obj ? await obj.text() : '' });
  }

  const vRow = await c.env.DB.prepare(
    'SELECT * FROM script_versions WHERE id = ? AND script_id = ?',
  )
    .bind(versionId, id)
    .first<DbScriptVersionRow>();
  if (!vRow) return c.json({ error: '版本记录不存在' }, 404);

  const obj = await c.env.SCRIPTS_BUCKET.get(vRow.r2_key);
  if (!obj) return c.json({ error: '该版本快照文件已丢失' }, 404);
  return c.json({ versionId, versionLabel: vRow.version_label, source: await obj.text() });
});

versionsRoutes.get('/:id/versions/:versionId/download', async (c) => {
  const id = c.req.param('id');
  const versionId = c.req.param('versionId');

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
  const scriptRow = await c.env.DB.prepare('SELECT * FROM scripts WHERE id = ?')
    .bind(id)
    .first<DbScriptRow>();
  if (!scriptRow || scriptRow.status === 'rejected') {
    return c.json({ error: '脚本不存在' }, 404);
  }

  const scriptRecord = rowToRecord(scriptRow);
  let r2Key = scriptRow.r2_key;
  let filename = scriptRow.filename;
  let versionMalicious = false;
  let preloadedSource: string | null = null;

  if (versionId === 'current') {
    versionMalicious = isMaliciousScript(scriptRow, scriptRecord);
  } else {
    const vRow = await c.env.DB.prepare(
      'SELECT * FROM script_versions WHERE id = ? AND script_id = ?',
    )
      .bind(versionId, id)
      .first<DbScriptVersionRow>();
    if (!vRow) return c.json({ error: '版本记录不存在' }, 404);
    r2Key = vRow.r2_key;
    const label = (vRow.version_label || `v${vRow.version_number}`).replace(/[^a-zA-Z0-9._-]/g, '_');
    filename = vRow.filename.replace(/(\.[^.]+)$/, `_${label}$1`);

    const storedVerdict = (vRow.audit_verdict || '').trim();
    const isCurrentVersionRow =
      vRow.r2_key === scriptRow.r2_key ||
      (vRow.version_number === 1 && scriptRow.r2_key.startsWith(`scripts/${id}/bundle/`));

    if (storedVerdict === 'malicious' || vRow.risk_level === 'critical') {
      versionMalicious = true;
    } else if (storedVerdict === '') {
      if (isCurrentVersionRow) {
        versionMalicious = isMaliciousScript(scriptRow, scriptRecord);
      } else {
        const snapObj = await c.env.SCRIPTS_BUCKET.get(r2Key);
        if (!snapObj) return c.json({ error: '版本文件丢失' }, 404);
        preloadedSource = await snapObj.text();
        const companionJsFiles: CompanionJsInput[] = [];
        for (const f of scriptRecord.files ?? []) {
          if (isAuditableCompanionFile(f)) {
            const compObj = await c.env.SCRIPTS_BUCKET.get(f.r2Key);
            if (compObj) {
              companionJsFiles.push({ name: f.name, source: await compObj.text() });
            }
          }
        }
        const scan = scanScriptBundle(preloadedSource, vRow.filename, companionJsFiles);
        if (scan.classification === 'malicious') {
          versionMalicious = true;
        }
      }
    } else if (isCurrentVersionRow && isMaliciousScript(scriptRow, scriptRecord)) {
      versionMalicious = true;
    }
  }

  if (versionMalicious) {
    const adminAuth = await checkAdminAuth(c.req.raw, c.env);
    if (!adminAuth.ok) {
      return c.json({ error: '该脚本已被判定为高危恶意代码，已禁止公开下载' }, 403);
    }
  }

  let responseBody: BodyInit;
  if (preloadedSource !== null) {
    responseBody = preloadedSource;
  } else {
    const obj = await c.env.SCRIPTS_BUCKET.get(r2Key);
    if (!obj) return c.json({ error: '版本文件丢失' }, 404);
    responseBody = obj.body;
  }

  return new Response(responseBody, {
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; sandbox",
      'Content-Disposition': `attachment; filename*=UTF-8''${encodeURIComponent(filename)}`,
    },
  });
});

versionsRoutes.post('/:id/versions/:versionId/rollback', async (c) => {
  const id = c.req.param('id');
  const versionId = c.req.param('versionId');
  await ensureSchema(c.env.DB);
  const ip = getClientIp(c.req.raw);
  const rl = await checkRateLimit(c.env.DB, ip, 'script_rollback', 12, 600);
  if (!rl.allowed) {
    return c.json(
      { error: `版本回滚过于频繁，请 ${rl.retryAfterSec} 秒后再试。` },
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
  if (!row.manage_token_hash || !(await constantTimeEqual(await sha256Hex(token), row.manage_token_hash))) {
    return c.json({ error: '作者管理口令不正确' }, 403);
  }
  if (row.status === 'rejected') {
    return c.json({ error: '脚本已被管理员下架，无法操作' }, 403);
  }

  const vRow = await c.env.DB.prepare(
    'SELECT * FROM script_versions WHERE id = ? AND script_id = ?',
  )
    .bind(versionId, id)
    .first<DbScriptVersionRow>();
  if (!vRow) return c.json({ error: '目标历史版本不存在' }, 404);

  const snapObj = await c.env.SCRIPTS_BUCKET.get(vRow.r2_key);
  if (!snapObj) return c.json({ error: '目标版本快照已丢失' }, 404);
  const source = await snapObj.text();

  const record = rowToRecord(row);
  const companionJsFiles: CompanionJsInput[] = [];
  const companionSources: Record<string, string> = {};
  let companionsBytes = 0;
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

  // 1. Scan & AI audit BEFORE writing immutable version object or updating D1
  const staticReport = scanScriptBundle(source, row.filename, companionJsFiles);
  const aiAudit = await runWorkersAiAudit(c.env.AI, c.env.AI_MODEL, source, staticReport, companionJsFiles);
  const nextStatus: ScriptStatus =
    aiAudit.verdict === 'safe' || aiAudit.verdict === 'privileged' ? 'published' : 'flagged';
  const entryBytes = new TextEncoder().encode(source).byteLength;
  const nextByteSize = entryBytes + companionsBytes;
  const nextHasScriptUI = staticReport.stats.hasScriptUI;
  const nextHasCompPreview = staticReport.stats.hasCompOps;
  const now = new Date().toISOString();

  // 2. Write immutable R2 object keyed by unique versionId (never overwrite row.r2_key in place)
  const nextVerId = crypto.randomUUID();
  const nextVerKey = `scripts/${id}/versions/${nextVerId}/${row.filename}`;
  await c.env.SCRIPTS_BUCKET.put(nextVerKey, source, {
    httpMetadata: { contentType: 'text/plain; charset=utf-8' },
    customMetadata: { scriptId: id, role: 'entry', filename: row.filename, versionId: nextVerId },
  });

  // 3. Insert script_versions row with retry on unique (script_id, version_number) conflict
  let assignedVerNum = 0;
  try {
    for (let attempt = 0; attempt < 3; attempt++) {
      const maxRow = await c.env.DB.prepare(
        'SELECT MAX(version_number) as max_v FROM script_versions WHERE script_id = ?',
      )
        .bind(id)
        .first<{ max_v: number | null }>();
      const nextVerNum = (maxRow?.max_v ?? 0) + 1;
      try {
        await c.env.DB.prepare(
          `INSERT INTO script_versions (
            id, script_id, version_number, version_label, changelog, filename, r2_key, byte_size, risk_level, audit_verdict, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
          .bind(
            nextVerId,
            id,
            nextVerNum,
            `v${nextVerNum}`,
            `回滚自 ${vRow.version_label || `v${vRow.version_number}`}`,
            row.filename,
            nextVerKey,
            entryBytes,
            staticReport.riskLevel,
            aiAudit.verdict || staticReport.classification,
            now,
          )
          .run();
        assignedVerNum = nextVerNum;
        break;
      } catch (err) {
        if (isUniqueConstraintError(err) && attempt < 2) {
          continue;
        }
        throw err;
      }
    }
  } catch (err) {
    await cleanupPendingVersionSnapshot(c.env, nextVerId, nextVerKey, id);
    throw err;
  }

  let updatedEntry = false;
  let nextFiles = (record.files ?? []).map((f) => {
    if (f.role === 'entry') {
      updatedEntry = true;
      return { ...f, byteSize: entryBytes, r2Key: nextVerKey };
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
        r2Key: nextVerKey,
      },
      ...nextFiles,
    ];
  }

  let updateResult: D1Result;
  try {
    updateResult = await c.env.DB.prepare(
      `UPDATE scripts
       SET r2_key = ?, byte_size = ?, status = ?, risk_level = ?,
           static_report_json = ?, ai_audit_json = ?, files_json = ?,
           has_script_ui = ?, has_comp_preview = ?, updated_at = ?
       WHERE id = ? AND status != 'rejected' AND (SELECT MAX(version_number) FROM script_versions WHERE script_id = ?) = ?`,
    )
      .bind(
        nextVerKey,
        nextByteSize,
        nextStatus,
        staticReport.riskLevel,
        JSON.stringify(staticReport),
        JSON.stringify(aiAudit),
        JSON.stringify(nextFiles),
        nextHasScriptUI ? 1 : 0,
        nextHasCompPreview ? 1 : 0,
        now,
        id,
        id,
        assignedVerNum,
      )
      .run();
  } catch (err) {
    await cleanupPendingVersionSnapshot(c.env, nextVerId, nextVerKey, id);
    throw err;
  }

  if (Number(updateResult.meta?.changes ?? 0) === 0) {
    await cleanupPendingVersionSnapshot(c.env, nextVerId, nextVerKey, id);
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

  await deleteBundleZipCache(c.env.SCRIPTS_BUCKET, id, row.r2_key);

  const updated: ScriptDetail = {
    ...record,
    byteSize: nextByteSize,
    status: nextStatus,
    riskLevel: staticReport.riskLevel,
    staticReport,
    aiAudit,
    files: nextFiles,
    hasScriptUI: nextHasScriptUI,
    hasCompPreview: nextHasCompPreview,
    updatedAt: now,
    source,
    companionSources: Object.keys(companionSources).length > 0 ? companionSources : undefined,
  };
  return c.json({ script: updated });
});
