-- +goose Up
-- expand-safe: widens a kind CHECK and adds two tables; older code neither reads nor writes them (D236).

ALTER TABLE cluster_policy DROP CONSTRAINT IF EXISTS cluster_policy_kind_check;
ALTER TABLE cluster_policy ADD CONSTRAINT cluster_policy_kind_check CHECK (
    kind IN ('risk', 'sla', 'feeds', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'access_binding', 'automation_policy', 'cluster_scan_source')
);

-- What was last read of the reports of one resource about one workload, for each ClusterScanSource.
CREATE TABLE cluster_report_state (
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    resource TEXT NOT NULL,
    workload_key TEXT NOT NULL,
    workload JSONB NOT NULL,
    digest TEXT NOT NULL,
    reports INTEGER NOT NULL,
    fewer_since TIMESTAMPTZ,
    content_sha TEXT NOT NULL,
    asset_id UUID NOT NULL REFERENCES asset(id) ON DELETE CASCADE,
    ingest_run_id UUID, -- no reference: the run may be deleted before the state is
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (source, resource, tenant_id, workload_key)
);
CREATE INDEX cluster_report_state_tenant ON cluster_report_state (tenant_id);
CREATE INDEX cluster_report_state_asset ON cluster_report_state (asset_id);
ALTER TABLE cluster_report_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE cluster_report_state FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON cluster_report_state
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

-- What the last look of each source gave. It is of the cluster and of no tenant; the API tells a tenant only its own part.
CREATE TABLE cluster_scan_source_status (
    name TEXT PRIMARY KEY,
    status JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON cluster_report_state TO rampart_app, rampart_system;
    GRANT SELECT ON cluster_report_state TO rampart_ro;
    GRANT SELECT, INSERT, UPDATE, DELETE ON cluster_scan_source_status TO rampart_system;
    GRANT SELECT ON cluster_scan_source_status TO rampart_app, rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS cluster_scan_source_status;
DROP TABLE IF EXISTS cluster_report_state;
DELETE FROM cluster_policy WHERE kind = 'cluster_scan_source';
ALTER TABLE cluster_policy DROP CONSTRAINT IF EXISTS cluster_policy_kind_check;
ALTER TABLE cluster_policy ADD CONSTRAINT cluster_policy_kind_check CHECK (
    kind IN ('risk', 'sla', 'feeds', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'access_binding', 'automation_policy')
);
