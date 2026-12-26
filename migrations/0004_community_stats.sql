-- Add community engagement counters
ALTER TABLE scripts ADD COLUMN views_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scripts ADD COLUMN downloads_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE scripts ADD COLUMN likes_count INTEGER NOT NULL DEFAULT 0;
