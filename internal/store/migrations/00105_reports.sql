-- +goose Up
-- expand-safe: widens a kind CHECK and adds two tables; older code neither reads nor writes them (D241).

ALTER TABLE policy_object DROP CONSTRAINT IF EXISTS policy_object_kind_check;
ALTER TABLE policy_object ADD CONSTRAINT policy_object_kind_check CHECK (
    kind IN ('sla', 'risk', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'report_ingest', 'access_binding', 'automation_policy', 'exception', 'custom_role', 'dedup', 'scheduled_report')
);

-- Since when a ScheduledReport counts: when it was first seen, changed its times or was taken up again, and then the time of its last report.
CREATE TABLE report_schedule (
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    source TEXT NOT NULL, -- namespace/name
    schedule TEXT NOT NULL,
    since TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, source)
);

-- The reports that were made. pdf is NULL when one could not be made; error says why.
CREATE TABLE report (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    title TEXT NOT NULL,
    due_at TIMESTAMPTZ NOT NULL,
    period_from TIMESTAMPTZ NOT NULL,
    period_to TIMESTAMPTZ NOT NULL,
    applications TEXT[] NOT NULL DEFAULT '{}',
    connectors TEXT[] NOT NULL DEFAULT '{}',
    pdf BYTEA,
    error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, source, due_at)
);
CREATE INDEX idx_report_tenant ON report (tenant_id, created_at DESC);

ALTER TABLE report_schedule ENABLE ROW LEVEL SECURITY;
ALTER TABLE report_schedule FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON report_schedule
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());
ALTER TABLE report ENABLE ROW LEVEL SECURITY;
ALTER TABLE report FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON report
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON report_schedule, report TO rampart_app, rampart_system;
    GRANT SELECT ON report_schedule, report TO rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS report;
DROP TABLE IF EXISTS report_schedule;
DELETE FROM policy_object WHERE kind = 'scheduled_report';
ALTER TABLE policy_object DROP CONSTRAINT IF EXISTS policy_object_kind_check;
ALTER TABLE policy_object ADD CONSTRAINT policy_object_kind_check CHECK (
    kind IN ('sla', 'risk', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'report_ingest', 'access_binding', 'automation_policy', 'exception', 'custom_role', 'dedup')
);
