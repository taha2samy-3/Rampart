-- +goose Up
-- expand-safe: adds nullable columns; older code neither reads nor writes them (D257).

-- What the Feeds page says about a round: which feed runs, since when, and in which order the others follow.
ALTER TABLE feed_state ADD COLUMN queue_position INT;       -- 1 is the next one to run; NULL when the feed is not waiting
ALTER TABLE feed_state ADD COLUMN started_at TIMESTAMPTZ;   -- when its newest step began
ALTER TABLE feed_state ADD COLUMN finished_at TIMESTAMPTZ;  -- when its newest step ended, well or badly (last_sync: the last that ended well)
ALTER TABLE feed_state ADD COLUMN duration_ms BIGINT;       -- how long the last step that ended well took
ALTER TABLE feed_state ADD COLUMN progress JSONB;           -- how far the step that runs is (domain.FeedProgress); of an earlier one otherwise
ALTER TABLE feed_state ADD COLUMN first_sync TIMESTAMPTZ;   -- when its data was there for the first time; NULL: not yet, or before this column

-- The first failure of a feed used to be written as its last sync, so a feed that never worked said "synced today".
UPDATE feed_state SET last_sync = NULL WHERE records = 0 AND status <> 'success' AND cursor IS NULL;

-- +goose Down
ALTER TABLE feed_state DROP COLUMN IF EXISTS first_sync;
ALTER TABLE feed_state DROP COLUMN IF EXISTS progress;
ALTER TABLE feed_state DROP COLUMN IF EXISTS duration_ms;
ALTER TABLE feed_state DROP COLUMN IF EXISTS finished_at;
ALTER TABLE feed_state DROP COLUMN IF EXISTS started_at;
ALTER TABLE feed_state DROP COLUMN IF EXISTS queue_position;
