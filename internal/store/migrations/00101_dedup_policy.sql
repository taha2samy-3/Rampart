-- +goose Up
-- expand-safe: widens two kind CHECKs, adds a nullable column with its indexes and a table; older code neither reads nor writes them (D237).

ALTER TABLE policy_object DROP CONSTRAINT IF EXISTS policy_object_kind_check;
ALTER TABLE policy_object ADD CONSTRAINT policy_object_kind_check CHECK (
    kind IN ('sla', 'risk', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'report_ingest', 'access_binding', 'automation_policy', 'exception', 'custom_role', 'dedup')
);
ALTER TABLE cluster_policy DROP CONSTRAINT IF EXISTS cluster_policy_kind_check;
ALTER TABLE cluster_policy ADD CONSTRAINT cluster_policy_kind_check CHECK (
    kind IN ('risk', 'sla', 'feeds', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'access_binding', 'automation_policy', 'cluster_scan_source', 'dedup')
);

-- 'aside': a DedupPolicy made the finding a duplicate of another tool's. 'apart': a person took it out again. NULL: neither.
ALTER TABLE finding ADD COLUMN cross_tool TEXT CHECK (cross_tool IN ('aside', 'apart'));
CREATE INDEX idx_finding_cross_tool ON finding (tenant_id, duplicate_of_id) WHERE cross_tool = 'aside';
-- The group of a finding: the same issue on the same asset and track, whichever application it is in.
CREATE INDEX idx_finding_correlated ON finding (tenant_id, correlation_key) WHERE correlation_key IS NOT NULL;

-- With which policy all the groups of a tenant were last looked at, and when.
CREATE TABLE dedup_state (
    tenant_id UUID PRIMARY KEY REFERENCES tenant(id) ON DELETE CASCADE,
    policy_hash TEXT NOT NULL,
    checked_at TIMESTAMPTZ NOT NULL
);
ALTER TABLE dedup_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE dedup_state FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON dedup_state
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON dedup_state TO rampart_app, rampart_system;
    GRANT SELECT ON dedup_state TO rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS dedup_state;
-- What was put aside is open again: the older version would take it for a person's duplicate.
UPDATE finding SET state = coalesce(previous_state, 'open'), previous_state = NULL, resolution = NULL, resolved_at = NULL, duplicate_of_id = NULL, version = version + 1
    WHERE cross_tool = 'aside' AND state = 'duplicate';
DROP INDEX IF EXISTS idx_finding_correlated;
DROP INDEX IF EXISTS idx_finding_cross_tool;
ALTER TABLE finding DROP COLUMN IF EXISTS cross_tool;
DELETE FROM policy_object WHERE kind = 'dedup';
DELETE FROM cluster_policy WHERE kind = 'dedup';
ALTER TABLE policy_object DROP CONSTRAINT IF EXISTS policy_object_kind_check;
ALTER TABLE policy_object ADD CONSTRAINT policy_object_kind_check CHECK (
    kind IN ('sla', 'risk', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'report_ingest', 'access_binding', 'automation_policy', 'exception', 'custom_role')
);
ALTER TABLE cluster_policy DROP CONSTRAINT IF EXISTS cluster_policy_kind_check;
ALTER TABLE cluster_policy ADD CONSTRAINT cluster_policy_kind_check CHECK (
    kind IN ('risk', 'sla', 'feeds', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'access_binding', 'automation_policy', 'cluster_scan_source')
);
