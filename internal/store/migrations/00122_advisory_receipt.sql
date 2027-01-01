-- +goose Up
-- expand-safe: adds a table that the old binary neither reads nor writes
-- The advisories without a package that a feed has written. One with packages has rows in vulnerability_affected; for these nothing else
-- says it, since their id can be known from another advisory that lists it as an alias (docs/16 D294).
CREATE TABLE advisory_receipt (
    source      TEXT NOT NULL, -- the feed
    advisory_id TEXT NOT NULL, -- the id the feed gives the record
    PRIMARY KEY (source, advisory_id)
);

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON advisory_receipt TO rampart_system;
    GRANT SELECT ON advisory_receipt TO rampart_app, rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS advisory_receipt;
