-- +goose Up
-- expand-safe: adds a new RLS-protected table, and drops package_metadata, which no released binary reads or writes
-- (its only caller was a store test): it had no tenant, so a private registry's answer would have been seen by every
-- tenant (docs/56 R6, D175).
DROP TABLE IF EXISTS package_metadata;

-- The latest version of a package as the registries a tenant declares say it (D175). One row per package of the
-- tenant's current SBOMs, keyed by its purl without version; refreshed when expires_at has passed. error is the
-- reason the last attempt failed, with the last good answer kept.
CREATE TABLE package_latest (
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    purl_base TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    latest_version TEXT NOT NULL DEFAULT '',
    published_at TIMESTAMPTZ,
    registry TEXT NOT NULL DEFAULT '',        -- the PackageRegistry that answered: cluster/<name> or <namespace>/<name>
    fetched_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    error TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (tenant_id, purl_base)
);
CREATE INDEX idx_package_latest_expiry ON package_latest (tenant_id, expires_at);
ALTER TABLE package_latest ENABLE ROW LEVEL SECURITY;
ALTER TABLE package_latest FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON package_latest
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT ON package_latest TO rampart_app, rampart_ro;
    GRANT SELECT, INSERT, UPDATE, DELETE ON package_latest TO rampart_system;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS package_latest;
