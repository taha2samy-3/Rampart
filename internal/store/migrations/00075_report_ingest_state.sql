-- +goose Up
-- expand-safe: adds a new RLS-protected table; nothing reads or writes it before this release (A3, D177).

-- What the server last did with a ReportIngest resource: the upload key of the spec it acted on, the run it started,
-- or why it has not started one (the object is not there yet, the application does not exist, the parser cannot run
-- here, the object is outside the tenant's prefix). The operator reads it to write the resource's status.
CREATE TABLE report_ingest_state (
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    upload_key TEXT NOT NULL,
    ingest_run_id UUID,                      -- no foreign key: run retention never blocks
    reason TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, namespace, name)
);
ALTER TABLE report_ingest_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE report_ingest_state FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON report_ingest_state
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON report_ingest_state TO rampart_app, rampart_system;
    GRANT SELECT ON report_ingest_state TO rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS report_ingest_state;
