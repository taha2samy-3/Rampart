-- +goose Up
-- expand-safe: adds columns with empty/NULL defaults to package_latest and package_version_published; older binaries keep reading and writing valid rows.
ALTER TABLE package_latest
    ADD COLUMN IF NOT EXISTS latest_commit TEXT NOT NULL DEFAULT '';

ALTER TABLE package_version_published
    ADD COLUMN IF NOT EXISTS resolved_tag TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS compare_status TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS behind_by INT,
    ADD COLUMN IF NOT EXISTS compared_against TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE package_version_published
    DROP COLUMN IF EXISTS compared_against,
    DROP COLUMN IF EXISTS behind_by,
    DROP COLUMN IF EXISTS compare_status,
    DROP COLUMN IF EXISTS resolved_tag;

ALTER TABLE package_latest
    DROP COLUMN IF EXISTS latest_commit;
