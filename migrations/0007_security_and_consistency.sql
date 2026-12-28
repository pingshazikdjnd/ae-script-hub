-- Rebuild rate_limits idempotently so both pre-ensureSchema and post-ensureSchema databases succeed
CREATE TABLE rate_limits_new (
  ip_hash TEXT NOT NULL,
  action TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL DEFAULT 1,
  expires_at INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (ip_hash, action, window_start)
);

INSERT INTO rate_limits_new (ip_hash, action, window_start, count)
  SELECT ip_hash, action, window_start, count FROM rate_limits;

DROP TABLE rate_limits;
ALTER TABLE rate_limits_new RENAME TO rate_limits;

CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start);
CREATE INDEX IF NOT EXISTS idx_rate_limits_expires ON rate_limits(expires_at);

-- Deduplicate any pre-existing duplicate version_number rows without deleting snapshots
WITH ranked AS (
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
WHERE id IN (SELECT id FROM ranked);

-- Enforce unique version numbers per script to prevent concurrent snapshot overwrites
CREATE UNIQUE INDEX IF NOT EXISTS idx_script_versions_uniq
  ON script_versions(script_id, version_number);