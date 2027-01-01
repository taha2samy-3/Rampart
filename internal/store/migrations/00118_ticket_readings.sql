-- +goose Up
-- expand-safe: new columns with defaults, an index and a policy; older code neither reads nor writes them (D287).

-- The ticket as it was seen on the platform the last time it was read.
ALTER TABLE ticket
    ADD COLUMN IF NOT EXISTS platform_id TEXT NOT NULL DEFAULT '',       -- the platform's own id, which stays when the key changes
    ADD COLUMN IF NOT EXISTS seen TEXT NOT NULL DEFAULT '' CHECK (seen IN ('', 'todo', 'doing', 'done')), -- empty: not read since Rampart changed it
    ADD COLUMN IF NOT EXISTS seen_status TEXT NOT NULL DEFAULT '',       -- the name of its status there
    ADD COLUMN IF NOT EXISTS seen_reason TEXT NOT NULL DEFAULT '',       -- why it is done
    ADD COLUMN IF NOT EXISTS seen_by TEXT NOT NULL DEFAULT '',           -- who closed it, where the platform tells
    ADD COLUMN IF NOT EXISTS assignee TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS seen_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS read_due TIMESTAMPTZ,                       -- when it is read again. Empty: now
    ADD COLUMN IF NOT EXISTS missing_at TIMESTAMPTZ,                     -- since when it is not found
    ADD COLUMN IF NOT EXISTS done_at TIMESTAMPTZ,                        -- since when a person has it closed while its finding is open
    ADD COLUMN IF NOT EXISTS answer TEXT NOT NULL DEFAULT ''             -- what Rampart answered to that
        CHECK (answer IN ('', 'waiting', 'requested', 'asked', 'back', 'stopped', 'left')),
    ADD COLUMN IF NOT EXISTS answer_note TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS sent_back INT NOT NULL DEFAULT 0;           -- how often it was opened again because a scan still found the fault

CREATE INDEX IF NOT EXISTS idx_ticket_read ON ticket (tenant_id, connector, read_due) WHERE state IN ('open', 'closed', 'missing');

ALTER TABLE tracker_state
    ADD COLUMN IF NOT EXISTS last_read_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS cannot_read BOOLEAN NOT NULL DEFAULT FALSE, -- the container has no such operation
    ADD COLUMN IF NOT EXISTS last_hook_at TIMESTAMPTZ,                   -- the last webhook that was proven to come from the platform
    ADD COLUMN IF NOT EXISTS hook_error TEXT NOT NULL DEFAULT '',        -- why the last one was refused
    ADD COLUMN IF NOT EXISTS hook_error_at TIMESTAMPTZ;

-- A webhook names the tracker by its id, /hooks/tracker/{id}, and has no tenant. As for connectors (00035), this shows the one row that the
-- handler names, for the one transaction in which it looks.
CREATE POLICY webhook_lookup ON ticket_tracker FOR SELECT
    USING (id = nullif(current_setting('app.webhook_connector_id', true), '')::uuid);

-- +goose Down
DROP POLICY IF EXISTS webhook_lookup ON ticket_tracker;
ALTER TABLE tracker_state
    DROP COLUMN IF EXISTS hook_error_at, DROP COLUMN IF EXISTS hook_error, DROP COLUMN IF EXISTS last_hook_at, DROP COLUMN IF EXISTS cannot_read,
    DROP COLUMN IF EXISTS last_read_at;
DROP INDEX IF EXISTS idx_ticket_read;
ALTER TABLE ticket
    DROP COLUMN IF EXISTS sent_back, DROP COLUMN IF EXISTS answer_note, DROP COLUMN IF EXISTS answer, DROP COLUMN IF EXISTS done_at,
    DROP COLUMN IF EXISTS missing_at, DROP COLUMN IF EXISTS read_due, DROP COLUMN IF EXISTS seen_at, DROP COLUMN IF EXISTS assignee,
    DROP COLUMN IF EXISTS seen_by, DROP COLUMN IF EXISTS seen_reason, DROP COLUMN IF EXISTS seen_status, DROP COLUMN IF EXISTS seen,
    DROP COLUMN IF EXISTS platform_id;
