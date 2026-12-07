-- +goose Up
-- expand-safe: adds a new RLS-protected table for TicketTracker tenant bindings (docs/49 section 3).
CREATE TABLE ticket_tracker (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    namespace TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    generation BIGINT NOT NULL DEFAULT 1,
    enabled BOOLEAN NOT NULL DEFAULT true,
    spec JSONB NOT NULL,
    status JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, namespace, name)
);
CREATE INDEX idx_ticket_tracker_tenant ON ticket_tracker (tenant_id, name);
ALTER TABLE ticket_tracker ENABLE ROW LEVEL SECURITY;
ALTER TABLE ticket_tracker FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ticket_tracker
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON ticket_tracker TO rampart_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ticket_tracker TO rampart_system;
    GRANT SELECT ON ticket_tracker TO rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS ticket_tracker;
