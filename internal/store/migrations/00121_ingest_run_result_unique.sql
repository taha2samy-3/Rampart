-- +goose Up
-- Ensures ingest_run_result can be upserted idempotently per batch transaction so a worker retry after
-- committing early batches does not lose fresh findings for the CI gate (H16).
DELETE FROM ingest_run_result a
USING ingest_run_result b
WHERE a.tenant_id = b.tenant_id
  AND a.ingest_run_id = b.ingest_run_id
  AND a.finding_key = b.finding_key
  AND (a.created_at < b.created_at OR (a.created_at = b.created_at AND a.id::text < b.id::text));

CREATE UNIQUE INDEX IF NOT EXISTS idx_ingest_run_result_run_key
    ON ingest_run_result (tenant_id, ingest_run_id, finding_key);

-- +goose Down
DROP INDEX IF EXISTS idx_ingest_run_result_run_key;
