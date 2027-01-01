-- +goose Up
-- expand-safe: widens policy_object kind CHECK for ReportIngest (A3) and adds team/on_call/labels on application (B4).
ALTER TABLE policy_object DROP CONSTRAINT IF EXISTS policy_object_kind_check;
ALTER TABLE policy_object ADD CONSTRAINT policy_object_kind_check CHECK (
    kind IN ('sla', 'risk', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'report_ingest')
);

ALTER TABLE application ADD COLUMN IF NOT EXISTS team TEXT NOT NULL DEFAULT '';
ALTER TABLE application ADD COLUMN IF NOT EXISTS on_call TEXT NOT NULL DEFAULT '';
ALTER TABLE application ADD COLUMN IF NOT EXISTS labels JSONB NOT NULL DEFAULT '{}'::jsonb;

-- +goose Down
ALTER TABLE application DROP COLUMN IF EXISTS labels;
ALTER TABLE application DROP COLUMN IF EXISTS on_call;
ALTER TABLE application DROP COLUMN IF EXISTS team;
ALTER TABLE policy_object DROP CONSTRAINT IF EXISTS policy_object_kind_check;
ALTER TABLE policy_object ADD CONSTRAINT policy_object_kind_check CHECK (
    kind IN ('sla', 'risk', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy')
);
