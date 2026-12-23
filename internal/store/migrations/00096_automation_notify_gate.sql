-- +goose Up
-- expand-safe: adds nullable columns and an index; older code neither reads nor writes them (D230).

-- The run whose message has still to tell people about this match, and NULL once it did or when nobody is to be told.
ALTER TABLE automation_match ADD COLUMN notify_batch UUID;
CREATE INDEX automation_match_notify ON automation_match (tenant_id, notify_batch) WHERE notify_batch IS NOT NULL;

-- The automation policy that makes the CI gate fail for a new finding of a build, and what it says.
ALTER TABLE ingest_run_result ADD COLUMN gate_policy TEXT, ADD COLUMN gate_reason TEXT;

-- +goose Down
ALTER TABLE ingest_run_result DROP COLUMN IF EXISTS gate_reason, DROP COLUMN IF EXISTS gate_policy;
DROP INDEX IF EXISTS automation_match_notify;
ALTER TABLE automation_match DROP COLUMN IF EXISTS notify_batch;
