-- +goose Up
-- expand-safe: adds columns that older code never reads; the constraints are on the new columns only (D264).

-- The team that answers for a finding, by its name only, and where the name comes from: 'codeowners' when the
-- application's CODEOWNERS file names a team for the finding's path, 'application' when it is the application's own
-- team, 'manual' when a person chose it (also when they chose nobody). A person's choice is never replaced.
ALTER TABLE finding ADD COLUMN IF NOT EXISTS team TEXT;
ALTER TABLE finding ADD COLUMN IF NOT EXISTS team_source TEXT CHECK (team_source IN ('codeowners', 'application', 'manual'));
CREATE INDEX IF NOT EXISTS idx_finding_tenant_team ON finding (tenant_id, lower(team)) WHERE team IS NOT NULL;

-- Whether the application's CODEOWNERS file assigns its findings, and the team a person chose for the application in
-- Rampart. The Application resource writes neither.
ALTER TABLE application ADD COLUMN IF NOT EXISTS codeowners_assigns BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE application ADD COLUMN IF NOT EXISTS assigned_team TEXT NOT NULL DEFAULT '' CHECK (length(assigned_team) <= 128);
ALTER TABLE application ADD COLUMN IF NOT EXISTS ownership_by TEXT NOT NULL DEFAULT '';
ALTER TABLE application ADD COLUMN IF NOT EXISTS ownership_at TIMESTAMPTZ;

-- +goose Down
ALTER TABLE application DROP COLUMN IF EXISTS ownership_at;
ALTER TABLE application DROP COLUMN IF EXISTS ownership_by;
ALTER TABLE application DROP COLUMN IF EXISTS assigned_team;
ALTER TABLE application DROP COLUMN IF EXISTS codeowners_assigns;
DROP INDEX IF EXISTS idx_finding_tenant_team;
ALTER TABLE finding DROP COLUMN IF EXISTS team_source;
ALTER TABLE finding DROP COLUMN IF EXISTS team;
