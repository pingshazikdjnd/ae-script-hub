-- Version snapshots for script changelog, diff comparison, and rollback
CREATE TABLE IF NOT EXISTS script_versions (
  id TEXT PRIMARY KEY,
  script_id TEXT NOT NULL,
  version_number INTEGER NOT NULL,
  version_label TEXT NOT NULL DEFAULT '',
  changelog TEXT NOT NULL DEFAULT '',
  filename TEXT NOT NULL,
  r2_key TEXT NOT NULL,
  byte_size INTEGER NOT NULL DEFAULT 0,
  risk_level TEXT NOT NULL DEFAULT 'low',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_script_versions_script
  ON script_versions (script_id, version_number DESC);

-- Lightweight anonymous compatibility reports & comments (Turnstile + IP-hash rate limited)
CREATE TABLE IF NOT EXISTS script_feedback (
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
);

CREATE INDEX IF NOT EXISTS idx_script_feedback_script
  ON script_feedback (script_id, is_pinned DESC, created_at DESC);
