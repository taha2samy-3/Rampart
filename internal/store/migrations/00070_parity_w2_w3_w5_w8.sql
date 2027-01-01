-- +goose Up
-- expand-safe: widens cluster_policy/policy_object kind CHECKs, application_type_check (AB6), and adds package_metadata (W2/W3) and tenant_snapshot (W8).
ALTER TABLE application DROP CONSTRAINT IF EXISTS application_type_check;
ALTER TABLE application ADD CONSTRAINT application_type_check CHECK (type IN ('', 'repo', 'machine'));

ALTER TABLE cluster_policy DROP CONSTRAINT IF EXISTS cluster_policy_kind_check;
ALTER TABLE cluster_policy ADD CONSTRAINT cluster_policy_kind_check CHECK (
    kind IN ('risk', 'sla', 'feeds', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy')
);

ALTER TABLE policy_object DROP CONSTRAINT IF EXISTS policy_object_kind_check;
ALTER TABLE policy_object ADD CONSTRAINT policy_object_kind_check CHECK (
    kind IN ('sla', 'risk', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy')
);

-- W2/W3: global package metadata cache for outdated package detection.
CREATE TABLE package_metadata (
    ecosystem TEXT NOT NULL,
    package_name TEXT NOT NULL,
    latest_version TEXT NOT NULL DEFAULT '',
    published_at TIMESTAMPTZ,
    fetched_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    source_registry TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (ecosystem, package_name)
);

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT ON package_metadata TO rampart_app, rampart_ro;
    GRANT SELECT, INSERT, UPDATE, DELETE ON package_metadata TO rampart_system;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- W8: daily tenant/application posture snapshots for historical trend views.
CREATE TABLE tenant_snapshot (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    application_id UUID REFERENCES application(id) ON DELETE CASCADE,
    snapshot_date DATE NOT NULL,
    critical INT NOT NULL DEFAULT 0,
    high INT NOT NULL DEFAULT 0,
    medium INT NOT NULL DEFAULT 0,
    low INT NOT NULL DEFAULT 0,
    info INT NOT NULL DEFAULT 0,
    posture_score INT NOT NULL DEFAULT 0,
    components_total INT NOT NULL DEFAULT 0,
    components_outdated INT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE NULLS NOT DISTINCT (tenant_id, application_id, snapshot_date)
);
CREATE INDEX idx_tenant_snapshot_lookup ON tenant_snapshot (tenant_id, application_id, snapshot_date DESC);
ALTER TABLE tenant_snapshot ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_snapshot FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenant_snapshot
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_snapshot TO rampart_app, rampart_system;
    GRANT SELECT ON tenant_snapshot TO rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS tenant_snapshot;
DROP TABLE IF EXISTS package_metadata;
ALTER TABLE application DROP CONSTRAINT IF EXISTS application_type_check;
ALTER TABLE application ADD CONSTRAINT application_type_check CHECK (type IN ('', 'repo'));
