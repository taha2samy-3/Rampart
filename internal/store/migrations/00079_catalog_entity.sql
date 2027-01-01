-- +goose Up
-- expand-safe: adds a new RLS-protected table; older code never reads it (B4, D193).

-- The Backstage entity that describes an application, read from the catalog-info.yaml its CI sends
-- (PUT /api/v1/applications/{id}/catalog-info). Its owner is the application's team when the Application resource
-- names none; the resource's own team is never replaced (D176). One per application.
CREATE TABLE application_catalog_entity (
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    application_id UUID NOT NULL REFERENCES application(id) ON DELETE CASCADE,
    content TEXT NOT NULL CHECK (octet_length(content) < 1048576),
    entity_ref TEXT NOT NULL CHECK (entity_ref = lower(entity_ref) AND length(entity_ref) <= 200),
    owner_ref TEXT NOT NULL CHECK (owner_ref = lower(owner_ref) AND (owner_ref LIKE 'group:%' OR owner_ref LIKE 'user:%') AND length(owner_ref) <= 200),
    system_ref TEXT NOT NULL DEFAULT '' CHECK (system_ref = lower(system_ref) AND length(system_ref) <= 200),
    lifecycle TEXT NOT NULL DEFAULT '' CHECK (length(lifecycle) <= 64),
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, application_id)
);
ALTER TABLE application_catalog_entity ENABLE ROW LEVEL SECURITY;
ALTER TABLE application_catalog_entity FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON application_catalog_entity
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON application_catalog_entity TO rampart_app, rampart_system;
    GRANT SELECT ON application_catalog_entity TO rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS application_catalog_entity;
