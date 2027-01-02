-- Persist per-version combined audit verdict so historical malicious snapshots remain gated
ALTER TABLE script_versions ADD COLUMN audit_verdict TEXT NOT NULL DEFAULT '';
