-- Add multi-file bundle manifest column
ALTER TABLE scripts ADD COLUMN files_json TEXT NOT NULL DEFAULT '[]';
