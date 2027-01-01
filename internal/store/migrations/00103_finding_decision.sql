-- +goose Up
-- expand-safe: adds a column that may be NULL and an index; older code does not read them, and its writes leave NULL (D239).

-- The row of the SLA policy's decision table that holds for the finding.
ALTER TABLE finding ADD COLUMN decision TEXT;
CREATE INDEX idx_finding_decision ON finding (tenant_id, decision) WHERE decision IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS idx_finding_decision;
ALTER TABLE finding DROP COLUMN IF EXISTS decision;
