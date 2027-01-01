-- +goose Up
-- expand-safe: a nullable column, two new tables and an index; older code neither reads nor writes them (D267).

-- An administrator asked for a scheduled task ahead of its time. The replica that takes it clears this when the run begins.
ALTER TABLE scheduled_task ADD COLUMN IF NOT EXISTS requested_at TIMESTAMPTZ;

-- How many runs of a task in a row went wrong for a tenant, and whether the tenant was told. No row: the last run went well.
CREATE TABLE scheduled_task_streak (
    task_id   TEXT NOT NULL REFERENCES scheduled_task(id) ON DELETE CASCADE,
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    failures  INT NOT NULL,                    -- 0: it works again, and the tenant is still to be told
    told      BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (task_id, tenant_id)
);
ALTER TABLE scheduled_task_streak ENABLE ROW LEVEL SECURITY;
ALTER TABLE scheduled_task_streak FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON scheduled_task_streak
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

-- The tools that stopped reporting on an application for longer than their source allows (ingestionPolicy.maxSilenceDays), and that the
-- tenant was told about. The row goes when a report comes again.
CREATE TABLE source_silence (
    tenant_id      UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    scan_source_id UUID NOT NULL REFERENCES scan_source(id) ON DELETE CASCADE,
    application_id UUID NOT NULL REFERENCES application(id) ON DELETE CASCADE,
    scanner_family TEXT NOT NULL,
    last_report_at TIMESTAMPTZ NOT NULL,
    told_at        TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, scan_source_id, application_id, scanner_family)
);
ALTER TABLE source_silence ENABLE ROW LEVEL SECURITY;
ALTER TABLE source_silence FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON source_silence
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

CREATE INDEX idx_ingest_run_source ON ingest_run (tenant_id, scan_source_id, application_id, scanner_family, created_at DESC);

-- +goose StatementBegin
DO $$
BEGIN
    GRANT UPDATE (requested_at) ON scheduled_task TO rampart_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON scheduled_task_streak, source_silence TO rampart_app, rampart_system;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP INDEX IF EXISTS idx_ingest_run_source;
DROP TABLE IF EXISTS source_silence;
DROP TABLE IF EXISTS scheduled_task_streak;
ALTER TABLE scheduled_task DROP COLUMN IF EXISTS requested_at;
