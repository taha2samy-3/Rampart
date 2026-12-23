-- +goose Up
-- expand-safe: widens two CHECKs with a value the old binary never writes, and adds a column with a default (D202).

-- A component policy is evaluated on SBOMs the way an analyzer is, so its evaluations are rows of sbom_analysis.
ALTER TABLE sbom_analysis DROP CONSTRAINT IF EXISTS sbom_analysis_analyzer_kind_check;
ALTER TABLE sbom_analysis ADD CONSTRAINT sbom_analysis_analyzer_kind_check CHECK (analyzer_kind IN ('external', 'sbom', 'policy'));
ALTER TABLE analyzer_event DROP CONSTRAINT IF EXISTS analyzer_event_analyzer_kind_check;
ALTER TABLE analyzer_event ADD CONSTRAINT analyzer_event_analyzer_kind_check CHECK (analyzer_kind IN ('external', 'sbom', 'policy'));

-- What the policy was evaluated with (its spec, the licence groups, the internal packages), so a change makes the SBOM due.
ALTER TABLE sbom_analysis ADD COLUMN input_digest TEXT NOT NULL DEFAULT '';

-- The sweep asks every minute which policies have been evaluated, to close the findings of those that are gone.
CREATE INDEX idx_sbom_analysis_policy ON sbom_analysis (tenant_id, analyzer_scope, analyzer_namespace, analyzer_name) WHERE analyzer_kind = 'policy';

-- +goose Down
DROP INDEX IF EXISTS idx_sbom_analysis_policy;
DELETE FROM sbom_analysis WHERE analyzer_kind = 'policy';
DELETE FROM analyzer_event WHERE analyzer_kind = 'policy';
ALTER TABLE sbom_analysis DROP COLUMN IF EXISTS input_digest;
ALTER TABLE analyzer_event DROP CONSTRAINT IF EXISTS analyzer_event_analyzer_kind_check;
ALTER TABLE analyzer_event ADD CONSTRAINT analyzer_event_analyzer_kind_check CHECK (analyzer_kind IN ('external', 'sbom'));
ALTER TABLE sbom_analysis DROP CONSTRAINT IF EXISTS sbom_analysis_analyzer_kind_check;
ALTER TABLE sbom_analysis ADD CONSTRAINT sbom_analysis_analyzer_kind_check CHECK (analyzer_kind IN ('external', 'sbom'));
