-- +goose Up
-- What Rampart does by itself at an interval, and how it went (D261). The queued jobs are in the schema river already.

-- One row for each task. The rows are the platform's, not a tenant's: a task works for every tenant in one run.
CREATE TABLE scheduled_task (
    id             TEXT PRIMARY KEY,          -- schedule.Task.ID
    lock_key       BIGINT NOT NULL,           -- the advisory lock its runs hold: held means that it runs now
    every_seconds  INT NOT NULL,
    started_at     TIMESTAMPTZ,               -- when the newest run began
    ended_at       TIMESTAMPTZ,               -- when the last run that ended did
    steady_since   TIMESTAMPTZ,               -- since when it has come round without a gap
    duration_ms    BIGINT,                    -- of that run
    failed         BOOLEAN NOT NULL DEFAULT FALSE, -- that run failed for everyone
    failed_tenants UUID[] NOT NULL DEFAULT '{}',   -- that run failed for these
    reason         TEXT NOT NULL DEFAULT ''   -- database | other; the error itself is only in the log
);

-- The runs of the last day: every run of a task that is not very frequent, and of a frequent one only those that failed.
CREATE TABLE scheduled_task_run (
    task_id        TEXT NOT NULL REFERENCES scheduled_task(id) ON DELETE CASCADE,
    started_at     TIMESTAMPTZ NOT NULL,
    failed         BOOLEAN NOT NULL DEFAULT FALSE,
    failed_tenants UUID[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (task_id, started_at)
);

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON scheduled_task, scheduled_task_run TO rampart_system;
    GRANT SELECT ON scheduled_task, scheduled_task_run TO rampart_app, rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS scheduled_task_run;
DROP TABLE IF EXISTS scheduled_task;
