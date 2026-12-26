import { Hono } from 'hono';
import { scanScriptBundle, type CompanionJsInput } from '../../shared/static-scanner.ts';
import { SAMPLE_SCRIPTS } from '../../shared/sample-scripts.ts';
import type { ScriptDetail, ScriptStatus, ScriptVersionRecord } from '../../shared/types.ts';
import { runWorkersAiAudit } from '../ai-auditor.ts';
import {
  ensureSchema,
  rowToRecord,
  versionRowToRecord,
  type Bindings,
  type DbScriptRow,
  type DbScriptVersionRow,
} from '../db.ts';
import { sha256Hex } from '../security.ts';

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

  const versions = rows.map((r, idx) => versionRowToRecord(r, idx === 0));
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

  let r2Key = scriptRow.r2_key;
  let filename = scriptRow.filename;
  if (versionId !== 'current') {
    const vRow = await c.env.DB.prepare(
      'SELECT * FROM script_versions WHERE id = ? AND script_id = ?',
    )
      .bind(versionId, id)
      .first<DbScriptVersionRow>();
    if (!vRow) return c.json({ error: '版本记录不存在' }, 404);
    r2Key = vRow.r2_key;
    const label = (vRow.version_label || `v${vRow.version_number}`).replace(/[^a-zA-Z0-9._-]/g, '_');
    filename = vRow.filename.replace(/(\.[^.]+)$/, `_${label}$1`);
  }

  const obj = await c.env.SCRIPTS_BUCKET.get(r2Key);
  if (!obj) return c.json({ error: '版本文件丢失' }, 404);

  return new Response(obj.body, {
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Content-Disposition': `attachment; filename*=UTF-8''${encodeURIComponent(filename)}`,
    },
  });
});

versionsRoutes.post('/:id/versions/:versionId/rollback', async (c) => {
  const id = c.req.param('id');
  const versionId = c.req.param('versionId');
  const token = c.req.header('x-manage-token')?.trim();
  if (!token) return c.json({ error: '缺少作者管理口令 (X-Manage-Token)' }, 401);

  await ensureSchema(c.env.DB);
  const row = await c.env.DB.prepare('SELECT * FROM scripts WHERE id = ?')
    .bind(id)
    .first<DbScriptRow>();
  if (!row) return c.json({ error: '脚本不存在' }, 404);
  if (!row.manage_token_hash || (await sha256Hex(token)) !== row.manage_token_hash) {
    return c.json({ error: '作者管理口令不正确' }, 403);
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

  await c.env.SCRIPTS_BUCKET.put(row.r2_key, source, {
    httpMetadata: { contentType: 'text/plain; charset=utf-8' },
    customMetadata: { scriptId: id, role: 'entry', filename: row.filename },
  });

  const staticReport = scanScriptBundle(source, row.filename, companionJsFiles);
  const aiAudit = await runWorkersAiAudit(c.env.AI, c.env.AI_MODEL, source, staticReport, companionJsFiles);
  const nextStatus: ScriptStatus =
    aiAudit.verdict === 'safe' || aiAudit.verdict === 'privileged' ? 'published' : 'flagged';
  const nextByteSize = new TextEncoder().encode(source).byteLength;
  const now = new Date().toISOString();

  const maxRow = await c.env.DB.prepare(
    'SELECT MAX(version_number) as max_v FROM script_versions WHERE script_id = ?',
  )
    .bind(id)
    .first<{ max_v: number | null }>();
  const nextVerNum = (maxRow?.max_v ?? 1) + 1;
  const nextVerId = crypto.randomUUID();
  const nextVerKey = `scripts/${id}/versions/v${nextVerNum}/${row.filename}`;
  await c.env.SCRIPTS_BUCKET.put(nextVerKey, source, {
    httpMetadata: { contentType: 'text/plain; charset=utf-8' },
  });

  await c.env.DB.prepare(
    `INSERT INTO script_versions (
      id, script_id, version_number, version_label, changelog, filename, r2_key, byte_size, risk_level, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      nextVerId,
      id,
      nextVerNum,
      `v${nextVerNum}`,
      `回滚自 ${vRow.version_label || `v${vRow.version_number}`}`,
      row.filename,
      nextVerKey,
      nextByteSize,
      staticReport.riskLevel,
      now,
    )
    .run();

  await c.env.DB.prepare(
    `UPDATE scripts
     SET byte_size = ?, status = ?, risk_level = ?, static_report_json = ?, ai_audit_json = ?, updated_at = ?
     WHERE id = ?`,
  )
    .bind(
      nextByteSize,
      nextStatus,
      staticReport.riskLevel,
      JSON.stringify(staticReport),
      JSON.stringify(aiAudit),
      now,
      id,
    )
    .run();

  const updated: ScriptDetail = {
    ...record,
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
