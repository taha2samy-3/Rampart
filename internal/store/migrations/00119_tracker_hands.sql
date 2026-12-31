-- +goose Up
-- expand-safe: two columns with a default; older code neither reads nor writes them (D292).

-- What a person can do with the tickets of a tracker from Rampart. The loop reads it from the container each minute.
ALTER TABLE tracker_state
    ADD COLUMN IF NOT EXISTS can_find BOOLEAN NOT NULL DEFAULT FALSE,   -- it finds a ticket that is there, so one can be linked
    ADD COLUMN IF NOT EXISTS can_assign BOOLEAN NOT NULL DEFAULT FALSE; -- it gives a ticket to somebody after it was opened

-- +goose Down
ALTER TABLE tracker_state DROP COLUMN IF EXISTS can_assign, DROP COLUMN IF EXISTS can_find;
