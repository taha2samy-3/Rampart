-- +goose Up
-- expand-safe: widens a kind CHECK, adds a nullable column and a table; older code neither reads nor writes them (D231).

ALTER TABLE policy_object DROP CONSTRAINT IF EXISTS policy_object_kind_check;
ALTER TABLE policy_object ADD CONSTRAINT policy_object_kind_check CHECK (
    kind IN ('sla', 'risk', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'report_ingest', 'access_binding', 'automation_policy', 'exception')
);

-- The Exception a risk acceptance comes from, <namespace>/<name>. NULL for one that a person asked for.
ALTER TABLE risk_acceptance ADD COLUMN exception_ref TEXT;

-- How far the server is with each Exception: the acceptance it led to, or what stands in the way.
CREATE TABLE exception_state (
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    spec_hash TEXT NOT NULL,
    risk_acceptance_id UUID REFERENCES risk_acceptance(id) ON DELETE CASCADE,
    problem TEXT NOT NULL DEFAULT '',
    checked_at TIMESTAMPTZ, -- NULL asks to compare all the findings with the condition now
    PRIMARY KEY (tenant_id, namespace, name)
);
CREATE INDEX exception_state_acceptance ON exception_state (risk_acceptance_id);
ALTER TABLE exception_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE exception_state FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON exception_state
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON exception_state TO rampart_app, rampart_system;
    GRANT SELECT ON exception_state TO rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS exception_state;
ALTER TABLE risk_acceptance DROP COLUMN IF EXISTS exception_ref;
DELETE FROM policy_object WHERE kind = 'exception';
ALTER TABLE policy_object DROP CONSTRAINT IF EXISTS policy_object_kind_check;
ALTER TABLE policy_object ADD CONSTRAINT policy_object_kind_check CHECK (
    kind IN ('sla', 'risk', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'report_ingest', 'access_binding', 'automation_policy')
);
