-- +goose Up
-- expand-safe: adds a column with a default; the old binary neither reads nor writes it, and 0 means what it meant before
-- The idle timeout of the identity provider the person signed in with (D227): session.idleTimeout of an IdentityProvider.
-- 0 when the provider sets none; the server's own idle timeout applies either way, and the shorter one ends the session.
ALTER TABLE session ADD COLUMN IF NOT EXISTS idle_timeout_seconds BIGINT NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE session DROP COLUMN IF EXISTS idle_timeout_seconds;
