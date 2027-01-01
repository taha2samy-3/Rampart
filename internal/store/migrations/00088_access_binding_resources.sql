-- +goose Up
-- expand-safe: widens two kind CHECKs and adds a column with a constant default; older code neither reads nor writes them (D213).

-- AccessBinding and ClusterAccessBinding are kept as resources, like the other policies.
ALTER TABLE cluster_policy DROP CONSTRAINT IF EXISTS cluster_policy_kind_check;
ALTER TABLE cluster_policy ADD CONSTRAINT cluster_policy_kind_check CHECK (
    kind IN ('risk', 'sla', 'feeds', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'access_binding')
);
ALTER TABLE policy_object DROP CONSTRAINT IF EXISTS policy_object_kind_check;
ALTER TABLE policy_object ADD CONSTRAINT policy_object_kind_check CHECK (
    kind IN ('sla', 'risk', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'report_ingest', 'access_binding')
);

-- The groups the identity provider gave at the sign-in: a binding of a group holds for its members' sessions.
ALTER TABLE session ADD COLUMN IF NOT EXISTS idp_groups TEXT[] NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE session DROP COLUMN IF EXISTS idp_groups;
DELETE FROM policy_object WHERE kind = 'access_binding';
DELETE FROM cluster_policy WHERE kind = 'access_binding';
ALTER TABLE policy_object DROP CONSTRAINT IF EXISTS policy_object_kind_check;
ALTER TABLE policy_object ADD CONSTRAINT policy_object_kind_check CHECK (
    kind IN ('sla', 'risk', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'report_ingest')
);
ALTER TABLE cluster_policy DROP CONSTRAINT IF EXISTS cluster_policy_kind_check;
ALTER TABLE cluster_policy ADD CONSTRAINT cluster_policy_kind_check CHECK (
    kind IN ('risk', 'sla', 'feeds', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy')
);
