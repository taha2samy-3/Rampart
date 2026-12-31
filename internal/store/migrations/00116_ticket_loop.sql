-- +goose Up
-- expand-safe: new columns with defaults and a new table; older code neither reads nor writes them (D281).

-- What Rampart is trying to do to a ticket that is not as it should be. sync_for is the state the other columns are about: when the ticket
-- should be something else, they start anew.
ALTER TABLE ticket
    ADD COLUMN IF NOT EXISTS sync_for TEXT NOT NULL DEFAULT '',            -- open or closed. Empty: the ticket is as it should be
    ADD COLUMN IF NOT EXISTS sync_attempts INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS sync_next_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS sync_error TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS sync_told BOOLEAN NOT NULL DEFAULT FALSE,     -- the comment that says why is written
    ADD COLUMN IF NOT EXISTS sync_called BOOLEAN NOT NULL DEFAULT FALSE,   -- a new ticket in its place was asked for, so look for it first
    ADD COLUMN IF NOT EXISTS sync_given_up BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS held BOOLEAN NOT NULL DEFAULT FALSE;          -- was not as it should be before Rampart followed tickets. A person decides

-- When the tracker was asked for the ticket. An answer can be lost, so whoever tries again looks for the ticket first.
ALTER TABLE action_ledger ADD COLUMN IF NOT EXISTS called_at TIMESTAMPTZ;
ALTER TABLE finding_group ADD COLUMN IF NOT EXISTS ticket_called_at TIMESTAMPTZ;

-- One row for each tracker of a tenant. The name is empty for a tracker that could not be set up at all.
CREATE TABLE tracker_state (
    tenant_id   UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    connector   TEXT NOT NULL,
    active      BOOLEAN NOT NULL DEFAULT FALSE,                             -- the one that opens tickets now
    band        TEXT NOT NULL DEFAULT '',                                   -- from which band on, as it was applied
    started_at  TIMESTAMPTZ,                                                -- since when its tickets are followed
    health      TEXT NOT NULL DEFAULT 'working' CHECK (health IN ('working', 'paused', 'unreachable', 'busy')),
    message     TEXT NOT NULL DEFAULT '',
    since       TIMESTAMPTZ,
    tries       INT NOT NULL DEFAULT 0,
    next_try_at TIMESTAMPTZ,
    told        BOOLEAN NOT NULL DEFAULT FALSE,                             -- the tenant was told that it does not work
    needs_create BOOLEAN NOT NULL DEFAULT FALSE,                            -- it answers, and refuses to open tickets
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, connector)
);
ALTER TABLE tracker_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE tracker_state FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tracker_state
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

CREATE TRIGGER live_tracker_state_ins AFTER INSERT ON tracker_state REFERENCING NEW TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION live_event_operations();
CREATE TRIGGER live_tracker_state_upd AFTER UPDATE ON tracker_state REFERENCING NEW TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION live_event_operations();

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON tracker_state TO rampart_app, rampart_system;
    GRANT SELECT ON tracker_state TO rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS tracker_state;
ALTER TABLE finding_group DROP COLUMN IF EXISTS ticket_called_at;
ALTER TABLE action_ledger DROP COLUMN IF EXISTS called_at;
ALTER TABLE ticket
    DROP COLUMN IF EXISTS held, DROP COLUMN IF EXISTS sync_given_up, DROP COLUMN IF EXISTS sync_called, DROP COLUMN IF EXISTS sync_told,
    DROP COLUMN IF EXISTS sync_error, DROP COLUMN IF EXISTS sync_next_at, DROP COLUMN IF EXISTS sync_attempts, DROP COLUMN IF EXISTS sync_for;
