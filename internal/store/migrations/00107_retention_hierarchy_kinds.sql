-- +goose Up
-- expand-safe: widens two kind CHECKs and adds columns that are nullable or have a default; older code neither reads nor writes them (D244).

ALTER TABLE policy_object DROP CONSTRAINT IF EXISTS policy_object_kind_check;
ALTER TABLE policy_object ADD CONSTRAINT policy_object_kind_check CHECK (
    kind IN ('sla', 'risk', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'report_ingest', 'access_binding', 'automation_policy', 'exception', 'custom_role', 'dedup', 'scheduled_report', 'retention')
);
ALTER TABLE cluster_policy DROP CONSTRAINT IF EXISTS cluster_policy_kind_check;
ALTER TABLE cluster_policy ADD CONSTRAINT cluster_policy_kind_check CHECK (
    kind IN ('risk', 'sla', 'feeds', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'access_binding', 'automation_policy', 'cluster_scan_source', 'dedup', 'retention')
);

-- The HierarchyNode resource that declares a node. 'none': an application's spec.hierarchy made it, or its resource was deleted.
ALTER TABLE hierarchy_node ADD COLUMN managed_by TEXT NOT NULL DEFAULT 'none' CHECK (managed_by IN ('none', 'crd'));
ALTER TABLE hierarchy_node ADD COLUMN resource_namespace TEXT;
ALTER TABLE hierarchy_node ADD COLUMN resource_name TEXT;
CREATE UNIQUE INDEX idx_hierarchy_node_resource ON hierarchy_node (tenant_id, resource_namespace, resource_name) WHERE managed_by = 'crd';

-- +goose Down
DROP INDEX IF EXISTS idx_hierarchy_node_resource;
ALTER TABLE hierarchy_node DROP COLUMN IF EXISTS resource_name;
ALTER TABLE hierarchy_node DROP COLUMN IF EXISTS resource_namespace;
ALTER TABLE hierarchy_node DROP COLUMN IF EXISTS managed_by;
DELETE FROM policy_object WHERE kind = 'retention';
DELETE FROM cluster_policy WHERE kind = 'retention';
ALTER TABLE policy_object DROP CONSTRAINT IF EXISTS policy_object_kind_check;
ALTER TABLE policy_object ADD CONSTRAINT policy_object_kind_check CHECK (
    kind IN ('sla', 'risk', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'report_ingest', 'access_binding', 'automation_policy', 'exception', 'custom_role', 'dedup', 'scheduled_report')
);
ALTER TABLE cluster_policy DROP CONSTRAINT IF EXISTS cluster_policy_kind_check;
ALTER TABLE cluster_policy ADD CONSTRAINT cluster_policy_kind_check CHECK (
    kind IN ('risk', 'sla', 'feeds', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'access_binding', 'automation_policy', 'cluster_scan_source', 'dedup')
);
