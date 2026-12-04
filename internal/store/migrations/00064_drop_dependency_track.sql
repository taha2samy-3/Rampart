-- +goose Up
-- contract: the second half of the Dependency-Track removal (D129, D156). The code that read and wrote these objects was removed in
-- D129 (2026-11-18), and every release since has run without it, so no binary still in service reads them (D124).
-- A ScanSource is where reports come from; it no longer pulls from Dependency-Track, so its pull columns and the policy that let the
-- Dependency-Track webhook find one source go too.
DROP POLICY IF EXISTS webhook_lookup ON scan_source;
DROP TABLE IF EXISTS dtrack_decision;
DROP TABLE IF EXISTS dtrack_project;
DROP TABLE IF EXISTS dtrack_sync;
ALTER TABLE scan_source
    DROP COLUMN IF EXISTS connector,
    DROP COLUMN IF EXISTS dtrack_spec,
    DROP COLUMN IF EXISTS schedule_seconds,
    DROP COLUMN IF EXISTS last_portfolio_sync_at,
    DROP COLUMN IF EXISTS last_portfolio_error;

-- +goose Down
-- The Dependency-Track integration is not restored by a rollback; the empty columns come back so an older binary's queries run.
ALTER TABLE scan_source
    ADD COLUMN IF NOT EXISTS connector TEXT,
    ADD COLUMN IF NOT EXISTS dtrack_spec JSONB,
    ADD COLUMN IF NOT EXISTS schedule_seconds INT,
    ADD COLUMN IF NOT EXISTS last_portfolio_sync_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS last_portfolio_error TEXT;
