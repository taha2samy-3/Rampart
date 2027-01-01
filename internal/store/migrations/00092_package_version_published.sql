-- +goose Up
-- expand-safe: a new table with row-level security; older code does not know it (docs/16 D222).
--
-- When each installed version of a package was published, as the registries a tenant declares say it. The date of a version does not
-- change, so a row with a date is never asked about again. One without a date says when to ask next, and error why the last try failed.
CREATE TABLE package_version_published (
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    purl_base TEXT NOT NULL,
    version TEXT NOT NULL,
    published_at TIMESTAMPTZ,
    fetched_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    error TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (tenant_id, purl_base, version)
);
ALTER TABLE package_version_published ENABLE ROW LEVEL SECURITY;
ALTER TABLE package_version_published FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON package_version_published
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT ON package_version_published TO rampart_app, rampart_ro;
    GRANT SELECT, INSERT, UPDATE, DELETE ON package_version_published TO rampart_system;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS package_version_published;
