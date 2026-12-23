-- +goose Up
-- expand-safe: widens two kind CHECKs and adds a table; older code neither reads nor writes them (D228).

-- AutomationPolicy and ClusterAutomationPolicy are kept as resources, like the other policies.
ALTER TABLE cluster_policy DROP CONSTRAINT IF EXISTS cluster_policy_kind_check;
ALTER TABLE cluster_policy ADD CONSTRAINT cluster_policy_kind_check CHECK (
    kind IN ('risk', 'sla', 'feeds', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'access_binding', 'automation_policy')
);
ALTER TABLE policy_object DROP CONSTRAINT IF EXISTS policy_object_kind_check;
ALTER TABLE policy_object ADD CONSTRAINT policy_object_kind_check CHECK (
    kind IN ('sla', 'risk', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'report_ingest', 'access_binding', 'automation_policy')
);

-- What each automation policy did, or would have done, to each finding it matched. One row for a policy and a finding:
-- a row whose mode is enforce also says that the policy acted, so it does not act on the finding again.
CREATE TABLE automation_match (
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    policy_ref TEXT NOT NULL, -- cluster:<name>, or <namespace>/<name>
    finding_id UUID NOT NULL REFERENCES finding(id) ON DELETE CASCADE,
    mode TEXT NOT NULL CHECK (mode IN ('simulate', 'enforce')),
    outcome TEXT NOT NULL CHECK (outcome IN ('simulated', 'applied', 'nothing_to_change', 'refused', 'error')),
    detail TEXT NOT NULL DEFAULT '',
    matched_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, policy_ref, finding_id)
);
-- Deleting a finding looks its rows up by finding_id, and the results of a policy are read newest first.
CREATE INDEX automation_match_finding ON automation_match (finding_id);
CREATE INDEX automation_match_recent ON automation_match (tenant_id, policy_ref, matched_at DESC, finding_id DESC);
ALTER TABLE automation_match ENABLE ROW LEVEL SECURITY;
ALTER TABLE automation_match FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON automation_match
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON automation_match TO rampart_app, rampart_system;
    GRANT SELECT ON automation_match TO rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS automation_match;
DELETE FROM policy_object WHERE kind = 'automation_policy';
DELETE FROM cluster_policy WHERE kind = 'automation_policy';
ALTER TABLE policy_object DROP CONSTRAINT IF EXISTS policy_object_kind_check;
ALTER TABLE policy_object ADD CONSTRAINT policy_object_kind_check CHECK (
    kind IN ('sla', 'risk', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'report_ingest', 'access_binding')
);
ALTER TABLE cluster_policy DROP CONSTRAINT IF EXISTS cluster_policy_kind_check;
ALTER TABLE cluster_policy ADD CONSTRAINT cluster_policy_kind_check CHECK (
    kind IN ('risk', 'sla', 'feeds', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'access_binding')
);
