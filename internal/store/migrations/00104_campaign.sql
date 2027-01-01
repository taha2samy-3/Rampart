-- +goose Up
-- expand-safe: adds columns that may be NULL and an index; older code does not read them, and its writes leave NULL (D240).

-- A group with a date is a campaign: until when, whom to ask, which filter chose its findings, and when it was ended.
ALTER TABLE finding_group
    ADD COLUMN due_on DATE,
    ADD COLUMN contact TEXT,
    ADD COLUMN query TEXT,
    ADD COLUMN closed_at TIMESTAMPTZ,
    ADD COLUMN closed_by TEXT,
    -- The last thing people were told: 100 it started, 7 and 1 days are left, -1 it is late.
    ADD COLUMN announced SMALLINT;
CREATE INDEX idx_finding_group_due ON finding_group (due_on) WHERE due_on IS NOT NULL AND closed_at IS NULL;

-- +goose Down
DROP INDEX IF EXISTS idx_finding_group_due;
ALTER TABLE finding_group
    DROP COLUMN IF EXISTS due_on,
    DROP COLUMN IF EXISTS contact,
    DROP COLUMN IF EXISTS query,
    DROP COLUMN IF EXISTS closed_at,
    DROP COLUMN IF EXISTS closed_by,
    DROP COLUMN IF EXISTS announced;
