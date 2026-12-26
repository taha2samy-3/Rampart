-- +goose Up
-- expand-safe: a new table, and one new column that older code never reads (D266).

-- What the CI gate answered for a build. A build asked again with the same result keeps its row and moves asked_at;
-- another result is another row, so a build that was refused and then passed shows both.
CREATE TABLE gate_verdict (
    id              UUID PRIMARY KEY,
    tenant_id       UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    scan_source_id  UUID NOT NULL REFERENCES scan_source(id) ON DELETE CASCADE,
    commit_sha      TEXT NOT NULL DEFAULT '',
    image_digest    TEXT NOT NULL DEFAULT '',
    repository      TEXT NOT NULL DEFAULT '',
    branch          TEXT NOT NULL DEFAULT '',
    pipeline_url    TEXT NOT NULL DEFAULT '',
    application_ids UUID[] NOT NULL DEFAULT '{}',
    run_ids         UUID[] NOT NULL DEFAULT '{}',
    expected        TEXT[] NOT NULL DEFAULT '{}',
    fail_on         TEXT NOT NULL,
    outcome         TEXT NOT NULL CHECK (outcome IN ('passed', 'blocked', 'run_failed', 'not_read', 'timed_out')),
    reasons         TEXT[] NOT NULL DEFAULT '{}',
    new_count       INT NOT NULL DEFAULT 0,
    fixed_count     INT NOT NULL DEFAULT 0,
    existing_count  INT NOT NULL DEFAULT 0,
    blocking_count  INT NOT NULL DEFAULT 0,       -- all of them; blocking holds the first of them only
    blocking        JSONB NOT NULL DEFAULT '[]',
    result_hash     TEXT NOT NULL,                -- of everything above that is the result
    asked           INT NOT NULL DEFAULT 1,       -- how many times this result was given
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    asked_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE gate_verdict ENABLE ROW LEVEL SECURITY;
ALTER TABLE gate_verdict FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON gate_verdict
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());
CREATE INDEX idx_gate_verdict_page ON gate_verdict (tenant_id, asked_at DESC, id DESC);
CREATE INDEX idx_gate_verdict_build ON gate_verdict (tenant_id, scan_source_id, commit_sha, image_digest, created_at DESC);
CREATE INDEX idx_gate_verdict_application ON gate_verdict USING gin (application_ids);
CREATE INDEX idx_gate_verdict_asked ON gate_verdict (asked_at);
GRANT SELECT, INSERT, UPDATE, DELETE ON gate_verdict TO rampart_app, rampart_system;

-- A new verdict refreshes the open pages (D91). One that is only asked again does not.
-- +goose StatementBegin
CREATE FUNCTION live_event_gate() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO live_event (tenant_id, topic) SELECT DISTINCT c.tenant_id, 'ingests' FROM changed c;
    RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE TRIGGER live_gate_verdict_ins AFTER INSERT ON gate_verdict REFERENCING NEW TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION live_event_gate();

-- A pull request's finding is in no other table, so its title was lost, and the gate could name a finding by its key only.
ALTER TABLE ingest_run_result ADD COLUMN IF NOT EXISTS title TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE ingest_run_result DROP COLUMN IF EXISTS title;
DROP TABLE IF EXISTS gate_verdict;
DROP FUNCTION IF EXISTS live_event_gate();
