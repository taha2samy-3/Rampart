-- +goose Up
-- expand-safe: a new table; older code does not know it (D204).

-- The SPDX licence list as its publisher gives it (ClusterFeed.spec.spdxLicenses). Global, like the other feeds' tables:
-- the system role writes it, and each sync replaces the whole list.
CREATE TABLE IF NOT EXISTS spdx_license (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    osi_approved BOOLEAN NOT NULL,
    fsf_libre BOOLEAN,                  -- NULL: the list does not say
    deprecated BOOLEAN NOT NULL,
    list_version TEXT NOT NULL,
    released_at DATE
);

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON spdx_license TO rampart_system;
    GRANT SELECT ON spdx_license TO rampart_app, rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS spdx_license;
