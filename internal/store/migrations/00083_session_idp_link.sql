-- +goose Up
-- expand-safe: adds nullable columns and partial indexes; older code neither reads nor writes them (D199).

-- The identity provider a session was signed in with, so that the provider can end it (SAML Single Logout, OIDC
-- Back-Channel Logout) and so that signing out of Rampart can sign out of the provider (RP- and SP-initiated logout).
--   idp_id       identity_provider.id at sign-in. No foreign key: a provider deleted later leaves its sessions to expire.
--   idp_name     the provider's name, to load it again at logout.
--   idp_subject  the OIDC sub, or the SAML NameID.
--   idp_session  the OIDC sid, or the SAML SessionIndex.
--   idp_token    the OIDC ID token, sealed with the server's session key (AES-256-GCM, bound to the session id); sent
--                as id_token_hint at logout. Never readable in the database.
ALTER TABLE session
    ADD COLUMN idp_id UUID,
    ADD COLUMN idp_name TEXT,
    ADD COLUMN idp_subject TEXT,
    ADD COLUMN idp_session TEXT,
    ADD COLUMN idp_token BYTEA;

CREATE INDEX idx_session_idp_subject ON session (idp_id, idp_subject) WHERE idp_id IS NOT NULL;
CREATE INDEX idx_session_idp_session ON session (idp_id, idp_session) WHERE idp_session IS NOT NULL;

-- +goose Down
DROP INDEX IF EXISTS idx_session_idp_session;
DROP INDEX IF EXISTS idx_session_idp_subject;
ALTER TABLE session
    DROP COLUMN IF EXISTS idp_token,
    DROP COLUMN IF EXISTS idp_session,
    DROP COLUMN IF EXISTS idp_subject,
    DROP COLUMN IF EXISTS idp_name,
    DROP COLUMN IF EXISTS idp_id;
