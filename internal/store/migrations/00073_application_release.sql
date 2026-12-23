-- +goose Up
-- expand-safe: adds application.release_tags (default empty: no application has releases until its resource names them)
-- and a new RLS-protected table; nothing reads or writes either before this release (D173).
ALTER TABLE application ADD COLUMN IF NOT EXISTS release_tags TEXT[] NOT NULL DEFAULT '{}';

-- One row per release of an application: a tag of its repository that matched spec.releases.tags (D173). first_seen
-- orders the releases; the latest one is the one the inventory shows on the 'release' track.
CREATE TABLE application_release (
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    application_id UUID NOT NULL REFERENCES application(id) ON DELETE CASCADE,
    tag TEXT NOT NULL,
    commit_sha TEXT NOT NULL DEFAULT '',
    ingest_run_id UUID NOT NULL,             -- the latest run on this release; no foreign key, so run retention never blocks
    first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, application_id, tag)
);
CREATE INDEX idx_application_release_order ON application_release (tenant_id, application_id, first_seen DESC);
ALTER TABLE application_release ENABLE ROW LEVEL SECURITY;
ALTER TABLE application_release FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON application_release
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON application_release TO rampart_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON application_release TO rampart_system;
    GRANT SELECT ON application_release TO rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS application_release;
ALTER TABLE application DROP COLUMN IF EXISTS release_tags;
