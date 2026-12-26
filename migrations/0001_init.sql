-- Initial D1 schema for AE Script Hub
CREATE TABLE IF NOT EXISTS scripts (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  author TEXT NOT NULL DEFAULT 'Anonymous',
  filename TEXT NOT NULL,
  r2_key TEXT NOT NULL,
  byte_size INTEGER NOT NULL DEFAULT 0,
  tags_json TEXT NOT NULL DEFAULT '[]',
  -- Moderation lifecycle: auditing | published | flagged | rejected
  status TEXT NOT NULL DEFAULT 'auditing',
  risk_level TEXT NOT NULL DEFAULT 'low',
  static_report_json TEXT NOT NULL DEFAULT '{}',
  ai_audit_json TEXT,
  has_script_ui INTEGER NOT NULL DEFAULT 0,
  has_comp_preview INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scripts_status_created ON scripts(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scripts_risk_level ON scripts(risk_level);
