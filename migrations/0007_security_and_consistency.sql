-- Add explicit expiration timestamp for cross-window rate limit pruning
ALTER TABLE rate_limits ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_rate_limits_expires ON rate_limits(expires_at);

-- Enforce unique version numbers per script to prevent concurrent snapshot overwrites
CREATE UNIQUE INDEX IF NOT EXISTS idx_script_versions_uniq
  ON script_versions(script_id, version_number);
