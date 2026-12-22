-- +goose Up
-- expand-safe: adds a new table; nothing reads or writes it before this release.
-- SAML assertion replay cache (docs/14 section 5, D172). An assertion id is recorded when it is accepted and refused
-- if it comes again before it expires. Global, like app_user: the id is checked before the tenant is known.
CREATE TABLE saml_assertion_seen (
    key TEXT PRIMARY KEY,                -- "<idp name>|<assertion id>"
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_saml_assertion_seen_expires ON saml_assertion_seen (expires_at);

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, DELETE ON saml_assertion_seen TO rampart_app, rampart_system;
    GRANT SELECT ON saml_assertion_seen TO rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS saml_assertion_seen;
