import type {
  AiAuditResult,
  BundleFileMeta,
  FeedbackVerdict,
  ScriptFeedbackRecord,
  ScriptRecord,
  ScriptStatus,
  ScriptVersionRecord,
  StaticScanReport,
  VfxBlendHint,
  VfxClipRecord,
  VfxClipStatus,
} from '../shared/types.ts';

export interface Bindings {
  DB: D1Database;
  SCRIPTS_BUCKET: R2Bucket;
  ASSETS?: { fetch: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response> };
  AI?: {
    run: (
      model: string,
      inputs: {
        messages: { role: 'system' | 'user'; content: string }[];
        max_tokens?: number;
        temperature?: number;
      },
    ) => Promise<{ response?: string } | Record<string, unknown>>;
  };
  AI_MODEL?: string;
  PUBLIC_UPLOAD_ENABLED?: string;
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET_KEY?: string;
  TURNSTILE_ALLOWED_HOSTNAMES?: string;
  ADMIN_SECRET?: string;
  ALLOW_LOCAL_ADMIN?: string;
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_AUD?: string;
}

export interface DbScriptRow {
  id: string;
  title: string;
  description: string;
  author: string;
  filename: string;
  r2_key: string;
  byte_size: number;
  tags_json: string;
  status: ScriptStatus;
  risk_level: ScriptRecord['riskLevel'];
  static_report_json: string;
  ai_audit_json: string | null;
  files_json?: string;
  manage_token_hash?: string | null;
  views_count?: number;
  downloads_count?: number;
  likes_count?: number;
  has_script_ui: number;
  has_comp_preview: number;
  created_at: string;
  updated_at: string;
}

export interface DbScriptVersionRow {
  id: string;
  script_id: string;
  version_number: number;
  version_label: string;
  changelog: string;
  filename: string;
  r2_key: string;
  byte_size: number;
  risk_level: ScriptRecord['riskLevel'];
  audit_verdict?: string;
  created_at: string;
}

export interface DbScriptFeedbackRow {
  id: string;
  script_id: string;
  author_name: string;
  ae_version: string;
  os_platform: string;
  verdict: FeedbackVerdict;
  content: string;
  is_pinned: number;
  author_reply: string | null;
  author_replied_at: string | null;
  ip_hash: string;
  created_at: string;
}

export interface DbVfxClipRow {
  id: string;
  title: string;
  description: string;
  author: string;
  filename: string;
  mime_type: string;
  r2_key: string;
  poster_r2_key: string | null;
  byte_size: number;
  duration_sec: number;
  width: number;
  height: number;
  blend_hint: VfxBlendHint;
  tags_json: string;
  status: VfxClipStatus;
  manage_token_hash: string | null;
  downloads_count: number;
  likes_count: number;
  created_at: string;
  updated_at: string;
}

export const UPLOAD_RATE_LIMIT = 5;
export const UPLOAD_RATE_WINDOW_SEC = 600;

let schemaPromise: Promise<void> | null = null;

export function resetSchemaForTest(): void {
  schemaPromise = null;
}

async function tryAddColumn(db: D1Database, sql: string): Promise<void> {
  try {
    await db.prepare(sql).run();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/duplicate column/i.test(msg)) {
      return;
    }
    throw err;
  }
}

export function isUniqueConstraintError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /unique/i.test(msg);
}

export function getBundleZipCacheKey(scriptId: string, versionStamp: string): string {
  const safeStamp = versionStamp.replace(/[^a-zA-Z0-9._-]/g, '_');
  return `scripts/${scriptId}/cache/bundle_${safeStamp}.zip`;
}

export async function deleteBundleZipCache(
  bucket: R2Bucket,
  scriptId: string,
  knownStamp?: string,
): Promise<void> {
  if (knownStamp) {
    await bucket.delete(getBundleZipCacheKey(scriptId, knownStamp)).catch(() => {});
  }
  if (typeof bucket.list === 'function') {
    try {
      const listed = await bucket.list({ prefix: `scripts/${scriptId}/cache/` });
      if (listed.objects.length > 0) {
        await Promise.all(listed.objects.map((obj) => bucket.delete(obj.key).catch(() => {})));
      }
    } catch {
      // Ignore list errors during best-effort cache cleanup
    }
  }
}

async function runSchemaMigrations(db: D1Database): Promise<void> {
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS scripts (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        author TEXT NOT NULL DEFAULT 'Anonymous',
        filename TEXT NOT NULL,
        r2_key TEXT NOT NULL,
        byte_size INTEGER NOT NULL DEFAULT 0,
        tags_json TEXT NOT NULL DEFAULT '[]',
        status TEXT NOT NULL DEFAULT 'auditing',
        risk_level TEXT NOT NULL DEFAULT 'low',
        static_report_json TEXT NOT NULL DEFAULT '{}',
        ai_audit_json TEXT,
        files_json TEXT NOT NULL DEFAULT '[]',
        manage_token_hash TEXT,
        views_count INTEGER NOT NULL DEFAULT 0,
        downloads_count INTEGER NOT NULL DEFAULT 0,
        likes_count INTEGER NOT NULL DEFAULT 0,
        has_script_ui INTEGER NOT NULL DEFAULT 0,
        has_comp_preview INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      )`,
    )
    .run();

  await tryAddColumn(db, `ALTER TABLE scripts ADD COLUMN files_json TEXT NOT NULL DEFAULT '[]'`);
  await tryAddColumn(db, `ALTER TABLE scripts ADD COLUMN manage_token_hash TEXT`);
  for (const col of ['views_count', 'downloads_count', 'likes_count']) {
    await tryAddColumn(db, `ALTER TABLE scripts ADD COLUMN ${col} INTEGER NOT NULL DEFAULT 0`);
  }

  await db
    .prepare(
      `CREATE INDEX IF NOT EXISTS idx_scripts_status_created ON scripts(status, created_at DESC)`,
    )
    .run();
  await db
    .prepare(`CREATE INDEX IF NOT EXISTS idx_scripts_risk_level ON scripts(risk_level)`)
    .run();

  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS rate_limits (
        ip_hash TEXT NOT NULL,
        action TEXT NOT NULL,
        window_start INTEGER NOT NULL,
        count INTEGER NOT NULL DEFAULT 1,
        expires_at INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (ip_hash, action, window_start)
      )`,
    )
    .run();

  await tryAddColumn(db, `ALTER TABLE rate_limits ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0`);
  await db
    .prepare(`CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start)`)
    .run();
  await db
    .prepare(`CREATE INDEX IF NOT EXISTS idx_rate_limits_expires ON rate_limits(expires_at)`)
    .run();

  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS script_versions (
        id TEXT PRIMARY KEY,
        script_id TEXT NOT NULL,
        version_number INTEGER NOT NULL,
        version_label TEXT NOT NULL DEFAULT '',
        changelog TEXT NOT NULL DEFAULT '',
        filename TEXT NOT NULL,
        r2_key TEXT NOT NULL,
        byte_size INTEGER NOT NULL DEFAULT 0,
        risk_level TEXT NOT NULL DEFAULT 'low',
        audit_verdict TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
      )`,
    )
    .run();

  await tryAddColumn(
    db,
    `ALTER TABLE script_versions ADD COLUMN audit_verdict TEXT NOT NULL DEFAULT ''`,
  );

  await db
    .prepare(
      `CREATE INDEX IF NOT EXISTS idx_script_versions_script
       ON script_versions (script_id, version_number DESC)`,
    )
    .run();

  await db
    .prepare(
      `WITH ranked AS (
         SELECT
           id,
           ROW_NUMBER() OVER (
             PARTITION BY script_id
             ORDER BY version_number ASC, created_at ASC, id ASC
           ) AS new_version_number
         FROM script_versions
         WHERE script_id IN (
           SELECT script_id
           FROM script_versions
           GROUP BY script_id, version_number
           HAVING COUNT(*) > 1
         )
       )
       UPDATE script_versions
       SET version_number = (
         SELECT new_version_number FROM ranked WHERE ranked.id = script_versions.id
       )
       WHERE id IN (SELECT id FROM ranked)`,
    )
    .run();

  await db
    .prepare(
      `CREATE UNIQUE INDEX IF NOT EXISTS idx_script_versions_uniq
       ON script_versions (script_id, version_number)`,
    )
    .run();

  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS script_feedback (
        id TEXT PRIMARY KEY,
        script_id TEXT NOT NULL,
        author_name TEXT NOT NULL DEFAULT '匿名用户',
        ae_version TEXT NOT NULL DEFAULT '',
        os_platform TEXT NOT NULL DEFAULT '',
        verdict TEXT NOT NULL DEFAULT 'works',
        content TEXT NOT NULL,
        is_pinned INTEGER NOT NULL DEFAULT 0,
        author_reply TEXT,
        author_replied_at TEXT,
        ip_hash TEXT NOT NULL,
        created_at TEXT NOT NULL
      )`,
    )
    .run();

  await db
    .prepare(
      `CREATE INDEX IF NOT EXISTS idx_script_feedback_script
       ON script_feedback (script_id, is_pinned DESC, created_at DESC)`,
    )
    .run();

  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS vfx_clips (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        author TEXT NOT NULL DEFAULT 'Anonymous',
        filename TEXT NOT NULL,
        mime_type TEXT NOT NULL DEFAULT 'video/mp4',
        r2_key TEXT NOT NULL,
        poster_r2_key TEXT,
        byte_size INTEGER NOT NULL DEFAULT 0,
        duration_sec REAL NOT NULL DEFAULT 0,
        width INTEGER NOT NULL DEFAULT 1920,
        height INTEGER NOT NULL DEFAULT 1080,
        blend_hint TEXT NOT NULL DEFAULT 'screen_add',
        tags_json TEXT NOT NULL DEFAULT '[]',
        status TEXT NOT NULL DEFAULT 'published',
        manage_token_hash TEXT,
        downloads_count INTEGER NOT NULL DEFAULT 0,
        likes_count INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      )`,
    )
    .run();

  await db
    .prepare(
      `CREATE INDEX IF NOT EXISTS idx_vfx_clips_status_created
       ON vfx_clips (status, created_at DESC)`,
    )
    .run();
}

export async function ensureSchema(db: D1Database): Promise<void> {
  if (!schemaPromise) {
    schemaPromise = runSchemaMigrations(db).catch((err) => {
      schemaPromise = null;
      throw err;
    });
  }
  return schemaPromise;
}

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function normalizeStaticReport(
  raw: Partial<StaticScanReport>,
  filename: string,
): StaticScanReport {
  const rawStats = raw.stats && typeof raw.stats === 'object' ? raw.stats : undefined;
  return {
    classification:
      raw.classification ??
      (raw.riskLevel === 'critical'
        ? 'malicious'
        : raw.riskLevel === 'high'
          ? 'suspicious'
          : raw.riskLevel === 'medium'
            ? 'privileged'
            : 'safe'),
    riskLevel: raw.riskLevel ?? 'low',
    score: typeof raw.score === 'number' && Number.isFinite(raw.score) ? raw.score : 0,
    parserMode: raw.parserMode === 'regex-fallback' ? 'regex-fallback' : 'ast',
    isJsxbin: Boolean(raw.isJsxbin),
    permissions: Array.isArray(raw.permissions) ? raw.permissions : [],
    requirements: Array.isArray(raw.requirements) ? raw.requirements : [],
    scannedFiles: Array.isArray(raw.scannedFiles) ? raw.scannedFiles : [filename],
    findings: Array.isArray(raw.findings) ? raw.findings : [],
    stats: {
      lines: typeof rawStats?.lines === 'number' ? rawStats.lines : 0,
      bytes: typeof rawStats?.bytes === 'number' ? rawStats.bytes : 0,
      hasScriptUI: Boolean(rawStats?.hasScriptUI),
      hasCompOps: Boolean(rawStats?.hasCompOps),
      directives: Array.isArray(rawStats?.directives) ? rawStats.directives : [],
    },
  };
}

export function rowToRecord(row: DbScriptRow): ScriptRecord {
  const rawStatic = safeJsonParse<Partial<StaticScanReport> | null>(row.static_report_json, null);
  const parsedStatic = rawStatic && typeof rawStatic === 'object' ? rawStatic : {};
  const staticReport = normalizeStaticReport(parsedStatic, row.filename);
  const rawAi = row.ai_audit_json ? safeJsonParse<AiAuditResult | null>(row.ai_audit_json, null) : null;
  const aiAudit = rawAi && typeof rawAi === 'object' ? rawAi : null;
  const rawTags = safeJsonParse<unknown>(row.tags_json, []);
  const tags = Array.isArray(rawTags)
    ? rawTags.filter((t): t is string => typeof t === 'string')
    : [];
  const rawFiles = safeJsonParse<unknown>(row.files_json, []);
  const files = Array.isArray(rawFiles) ? (rawFiles as BundleFileMeta[]) : [];

  return {
    id: row.id,
    title: row.title,
    description: row.description,
    author: row.author,
    filename: row.filename,
    byteSize: row.byte_size,
    tags,
    status: row.status,
    riskLevel: row.risk_level,
    staticReport,
    aiAudit,
    files:
      files.length > 0
        ? files
        : [
            {
              name: row.filename,
              role: 'entry',
              mimeType: 'text/plain; charset=utf-8',
              byteSize: row.byte_size,
              r2Key: row.r2_key,
            },
          ],
    hasScriptUI: Boolean(row.has_script_ui),
    hasCompPreview: Boolean(row.has_comp_preview),
    viewsCount: Number(row.views_count ?? 0),
    downloadsCount: Number(row.downloads_count ?? 0),
    likesCount: Number(row.likes_count ?? 0),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function sanitizeFilename(name: string, enforceJsx = false): string {
  const base = (name || '').split(/[\\/]/).pop() || '';
  const raw = base
    .replace(/[^a-zA-Z0-9._\-\u4e00-\u9fa5]/g, '_')
    .replace(/^\.+/, '');
  if (!raw || raw === '.' || raw === '..') {
    return enforceJsx ? 'script.jsx' : 'asset.bin';
  }
  let cleaned = raw;
  if (raw.length > 80) {
    const dotIdx = raw.lastIndexOf('.');
    const ext = dotIdx > 0 ? raw.slice(dotIdx) : '';
    if (/^\.[a-zA-Z0-9]{1,10}$/.test(ext)) {
      const stemMax = 80 - ext.length;
      cleaned = `${raw.slice(0, stemMax)}${ext}`;
    } else {
      cleaned = raw.slice(0, 80);
    }
  }
  if (enforceJsx && !/\.(jsx|jsxbin|js)$/i.test(cleaned)) {
    cleaned = `${cleaned.slice(0, 76)}.jsx`;
  }
  return cleaned;
}

export function base64ToUint8Array(b64: string): Uint8Array {
  const clean = b64.includes(',') ? b64.split(',').pop() || '' : b64;
  const bin = atob(clean);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

export function versionRowToRecord(row: DbScriptVersionRow, isCurrent = false): ScriptVersionRecord {
  return {
    id: row.id,
    scriptId: row.script_id,
    versionNumber: Number(row.version_number),
    versionLabel: row.version_label || `v${row.version_number}`,
    changelog: row.changelog || '',
    filename: row.filename,
    byteSize: Number(row.byte_size ?? 0),
    riskLevel: row.risk_level,
    createdAt: row.created_at,
    isCurrent,
  };
}

export function feedbackRowToRecord(row: DbScriptFeedbackRow): ScriptFeedbackRecord {
  return {
    id: row.id,
    scriptId: row.script_id,
    authorName: row.author_name || '匿名用户',
    aeVersion: row.ae_version || '',
    osPlatform: row.os_platform || '',
    verdict: row.verdict || 'comment',
    content: row.content,
    isPinned: Boolean(row.is_pinned),
    authorReply: row.author_reply,
    authorRepliedAt: row.author_replied_at,
    createdAt: row.created_at,
  };
}

export function vfxRowToRecord(row: DbVfxClipRow): VfxClipRecord {
  const rawTags = safeJsonParse<unknown>(row.tags_json, []);
  const tags = Array.isArray(rawTags)
    ? rawTags.filter((t): t is string => typeof t === 'string')
    : [];
  return {
    id: row.id,
    title: row.title,
    description: row.description || '',
    author: row.author || 'Anonymous',
    filename: row.filename,
    mimeType: row.mime_type || 'video/mp4',
    byteSize: Number(row.byte_size ?? 0),
    durationSec: Number(row.duration_sec ?? 0),
    width: Number(row.width ?? 1920),
    height: Number(row.height ?? 1080),
    blendHint: row.blend_hint || 'screen_add',
    tags,
    hasPoster: Boolean(row.poster_r2_key),
    status: row.status || 'published',
    downloadsCount: Number(row.downloads_count ?? 0),
    likesCount: Number(row.likes_count ?? 0),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export async function cleanupPendingVersionSnapshot(
  env: Pick<Bindings, 'DB' | 'SCRIPTS_BUCKET'>,
  versionId: string | null | undefined,
  versionKey: string | null | undefined,
  scriptId?: string | null,
): Promise<void> {
  if (scriptId && versionKey) {
    try {
      const liveRow = await env.DB.prepare('SELECT r2_key FROM scripts WHERE id = ?')
        .bind(scriptId)
        .first<{ r2_key: string | null }>();
      if (liveRow?.r2_key === versionKey) {
        return;
      }
    } catch {
      // Cannot verify whether scripts.r2_key points to this snapshot; preserve both DB & R2
      return;
    }
  }
  let dbDeleteSucceeded = true;
  if (versionId) {
    try {
      const res = await env.DB.prepare('DELETE FROM script_versions WHERE id = ?')
        .bind(versionId)
        .run();
      if ((res as { success?: unknown } | null | undefined)?.success === false) {
        dbDeleteSucceeded = false;
      }
    } catch {
      dbDeleteSucceeded = false;
    }
  }
  if (versionKey && dbDeleteSucceeded) {
    await env.SCRIPTS_BUCKET.delete(versionKey).catch(() => {});
  }
}

export async function deleteVfxClipAndFiles(env: Bindings, row: DbVfxClipRow): Promise<void> {
  const keys = [row.r2_key];
  if (row.poster_r2_key) keys.push(row.poster_r2_key);
  const res = await env.DB.prepare('DELETE FROM vfx_clips WHERE id = ?').bind(row.id).run();
  if ((res as { success?: unknown } | null | undefined)?.success === false) {
    throw new Error(`Failed to delete vfx clip ${row.id} from D1`);
  }
  await Promise.all(keys.map((k) => env.SCRIPTS_BUCKET.delete(k).catch(() => {})));
}

export async function deleteScriptAndFiles(env: Bindings, row: DbScriptRow): Promise<void> {
  const record = rowToRecord(row);
  const keys = new Set<string>([row.r2_key, `scripts/${row.id}/bundle/${row.filename}`]);
  for (const f of record.files ?? []) {
    if (f.r2Key) keys.add(f.r2Key);
  }
  try {
    const { results } = await env.DB.prepare('SELECT r2_key FROM script_versions WHERE script_id = ?')
      .bind(row.id)
      .all<{ r2_key: string }>();
    for (const v of results ?? []) {
      if (v.r2_key) keys.add(v.r2_key);
    }
  } catch {
    // Non-fatal if versions table empty
  }

  const results = await env.DB.batch([
    env.DB.prepare('DELETE FROM script_versions WHERE script_id = ?').bind(row.id),
    env.DB.prepare('DELETE FROM script_feedback WHERE script_id = ?').bind(row.id),
    env.DB.prepare('DELETE FROM scripts WHERE id = ?').bind(row.id),
  ]);
  for (const r of results) {
    if ((r as { success?: unknown } | null | undefined)?.success === false) {
      throw new Error(`Failed to delete script ${row.id} records from D1`);
    }
  }

  await deleteBundleZipCache(env.SCRIPTS_BUCKET, row.id, row.r2_key);
  await Promise.all(
    Array.from(keys).map((k) => env.SCRIPTS_BUCKET.delete(k).catch(() => {})),
  );
}
