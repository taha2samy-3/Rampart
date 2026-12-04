-- +goose Up
-- expand-safe: widens the kind CHECKs of cluster_policy and policy_object (the old binary never writes the new kind).
-- docs/54 W6, docs/16 D158: ClusterLicenseGroup and LicenseGroup are stored as policy objects of kind 'license_group',
-- with the last-valid-spec rule of every other policy kind (D41).
ALTER TABLE cluster_policy DROP CONSTRAINT IF EXISTS cluster_policy_kind_check;
ALTER TABLE cluster_policy ADD CONSTRAINT cluster_policy_kind_check CHECK (kind IN ('risk', 'sla', 'feeds', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group'));

ALTER TABLE policy_object DROP CONSTRAINT IF EXISTS policy_object_kind_check;
ALTER TABLE policy_object ADD CONSTRAINT policy_object_kind_check CHECK (kind IN ('sla', 'risk', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group'));

-- +goose Down
DELETE FROM cluster_policy WHERE kind = 'license_group';
ALTER TABLE cluster_policy DROP CONSTRAINT IF EXISTS cluster_policy_kind_check;
ALTER TABLE cluster_policy ADD CONSTRAINT cluster_policy_kind_check CHECK (kind IN ('risk', 'sla', 'feeds', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker'));

DELETE FROM policy_object WHERE kind = 'license_group';
ALTER TABLE policy_object DROP CONSTRAINT IF EXISTS policy_object_kind_check;
ALTER TABLE policy_object ADD CONSTRAINT policy_object_kind_check CHECK (kind IN ('sla', 'risk', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker'));
