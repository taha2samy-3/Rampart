-- +goose Up
-- contract: asset_version was created in 00001 for the commit or image digest of an asset (D10) and was never used: no binary
-- of any release reads or writes it (no Go file names it; checked by grep on 2026-12-04, docs/53 section 2). The SBOMs of a
-- track, listed by GET /applications/{id}/sboms, replace it (docs/54 Q5, docs/16 D159). Dropping a table nothing touches
-- cannot break the previous binary, so this is safe in one release (D124).
DROP TABLE IF EXISTS asset_version;

-- +goose Down
-- The empty table comes back, as 00001 made it, for an older binary's schema checks.
CREATE TABLE IF NOT EXISTS asset_version (
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    asset_id UUID NOT NULL REFERENCES asset(id) ON DELETE CASCADE,
    version TEXT NOT NULL,
    attributes JSONB NOT NULL DEFAULT '{}',
    first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, asset_id, version)
);
ALTER TABLE asset_version ENABLE ROW LEVEL SECURITY;
ALTER TABLE asset_version FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON asset_version;
CREATE POLICY tenant_isolation ON asset_version
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());
-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON asset_version TO rampart_app, rampart_system;
    GRANT SELECT ON asset_version TO rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd
