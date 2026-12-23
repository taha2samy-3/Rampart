-- +goose Up
-- expand-safe: a new column with a constant default; older code neither reads nor writes it (D207).

-- The machine an application of type 'machine' is (spec.machine.hostname, docs/36 section 16.1), lower case and with no
-- final dot; '' for every other application.
ALTER TABLE application ADD COLUMN IF NOT EXISTS hostname TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE application DROP COLUMN IF EXISTS hostname;
