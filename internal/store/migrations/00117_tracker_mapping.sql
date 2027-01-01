-- +goose Up
-- expand-safe: a new table; older code neither reads nor writes it (D282).

-- What on a platform stands for a person, a team, an application or a severity of Rampart, as it was chosen on the screen of the tracker.
-- target is what the container gave. Rampart reads no meaning into it. An empty one means that somebody chose none.
CREATE TABLE tracker_mapping (
    tenant_id   UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    connector   TEXT NOT NULL,
    kind        TEXT NOT NULL CHECK (kind IN ('person', 'team', 'application', 'severity')),
    source      TEXT NOT NULL CHECK (source <> ''),
    target      TEXT NOT NULL,
    target_name TEXT NOT NULL DEFAULT '',
    chosen_by   TEXT NOT NULL DEFAULT '',
    chosen_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, connector, kind, source)
);
ALTER TABLE tracker_mapping ENABLE ROW LEVEL SECURITY;
ALTER TABLE tracker_mapping FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tracker_mapping
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON tracker_mapping TO rampart_app, rampart_system;
    GRANT SELECT ON tracker_mapping TO rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS tracker_mapping;
