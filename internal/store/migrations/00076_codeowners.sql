-- +goose Up
-- expand-safe: adds a new RLS-protected table and two finding columns with defaults; older code never reads them (B4, D186).

-- An application's CODEOWNERS file, as its CI sends it (PUT /api/v1/applications/{id}/codeowners). One per
-- application: the file of the default branch, the one GitHub itself uses.
CREATE TABLE application_codeowners (
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    application_id UUID NOT NULL REFERENCES application(id) ON DELETE CASCADE,
    content TEXT NOT NULL CHECK (octet_length(content) < 3145728),  -- GitHub's limit: under 3 MB
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, application_id)
);
ALTER TABLE application_codeowners ENABLE ROW LEVEL SECURITY;
ALTER TABLE application_codeowners FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON application_codeowners
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

-- The code owners of the finding's file, as the file names them (@user, @org/team, e-mail), and who set the owner:
-- 'codeowners' when Rampart took it from that list, 'manual' when a person set or cleared it. A person's choice is
-- never replaced by the file.
ALTER TABLE finding ADD COLUMN IF NOT EXISTS codeowners TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE finding ADD COLUMN IF NOT EXISTS owner_source TEXT CHECK (owner_source IN ('codeowners', 'manual'));

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON application_codeowners TO rampart_app, rampart_system;
    GRANT SELECT ON application_codeowners TO rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
ALTER TABLE finding DROP COLUMN IF EXISTS owner_source;
ALTER TABLE finding DROP COLUMN IF EXISTS codeowners;
DROP TABLE IF EXISTS application_codeowners;
