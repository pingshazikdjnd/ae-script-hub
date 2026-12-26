-- Dedicated short VFX overlay & matte video clip library (<= 20s, <= 15MB)
CREATE TABLE IF NOT EXISTS vfx_clips (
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
);

CREATE INDEX IF NOT EXISTS idx_vfx_clips_status_created
  ON vfx_clips (status, created_at DESC);
