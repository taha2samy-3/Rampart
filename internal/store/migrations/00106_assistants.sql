-- +goose Up
-- expand-safe: adds one table; older code neither reads nor writes it (D242).

-- What a person lets an AI assistant do in their name: one row for each time they agree. The secrets are kept as SHA-256 hashes.
CREATE TABLE assistant_grant (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL,
    client_name TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    may_write BOOLEAN NOT NULL,
    -- The authorization code: exchanged once, within a minute. It stays, so that a second use is known for what it is.
    code_hash TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    code_expires_at TIMESTAMPTZ NOT NULL,
    code_used_at TIMESTAMPTZ,
    access_hash TEXT,
    access_expires_at TIMESTAMPTZ,
    refresh_hash TEXT,
    previous_refresh_hash TEXT,
    refreshed_at TIMESTAMPTZ,
    -- The sign-in it was given in, for the access bindings of groups (D213).
    idp_id UUID,
    idp_name TEXT,
    idp_subject TEXT,
    idp_groups TEXT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX idx_assistant_grant_code ON assistant_grant (tenant_id, code_hash);
CREATE UNIQUE INDEX idx_assistant_grant_access ON assistant_grant (tenant_id, access_hash) WHERE access_hash IS NOT NULL;
CREATE INDEX idx_assistant_grant_refresh ON assistant_grant (tenant_id, refresh_hash);
CREATE INDEX idx_assistant_grant_previous ON assistant_grant (tenant_id, previous_refresh_hash);
CREATE INDEX idx_assistant_grant_user ON assistant_grant (tenant_id, user_id);

ALTER TABLE assistant_grant ENABLE ROW LEVEL SECURITY;
ALTER TABLE assistant_grant FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON assistant_grant
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

-- +goose StatementBegin
DO $$ BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON assistant_grant TO rampart_app, rampart_system;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS assistant_grant;
