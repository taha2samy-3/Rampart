-- +goose Up
-- expand-safe: adds a nullable column; the old binary neither reads nor writes it, and null means what it meant before
-- One advisory of a distribution covers several releases, and may say which of its CVEs concern each one. Ubuntu does: a
-- notice about twelve CVEs lists eight of them for 24.04 (D216). cves holds that list for the row's release when it is
-- shorter than the advisory's; null means that the row is about every CVE the advisory names.
ALTER TABLE vulnerability_affected ADD COLUMN IF NOT EXISTS cves TEXT[];

-- +goose Down
ALTER TABLE vulnerability_affected DROP COLUMN IF EXISTS cves;
