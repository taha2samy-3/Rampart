-- +goose Up
-- expand-safe: a nullable column and two indexes; older code neither reads nor writes them (D268).

-- The person of a token that `rampart login` made. It ends with their membership, and never may more than they may.
ALTER TABLE api_token ADD COLUMN IF NOT EXISTS user_id UUID REFERENCES app_user(id) ON DELETE CASCADE;
CREATE INDEX idx_api_token_user ON api_token (tenant_id, user_id) WHERE user_id IS NOT NULL;
CREATE INDEX idx_api_token_expires ON api_token (expires_at);

-- The tokens of people that are good now were named after the e-mail. The first administrator token (scope *) is of the server, and a
-- name that two members have says nothing. Both tables have FORCE ROW LEVEL SECURITY; see 00058 for why it is lifted here.
ALTER TABLE api_token NO FORCE ROW LEVEL SECURITY;
ALTER TABLE tenant_member NO FORCE ROW LEVEL SECURITY;
UPDATE api_token t SET user_id = p.user_id
FROM (SELECT m.tenant_id, lower(u.email) AS email, (array_agg(m.user_id))[1] AS user_id
      FROM tenant_member m JOIN app_user u ON u.id = m.user_id WHERE u.email <> '' GROUP BY m.tenant_id, lower(u.email) HAVING count(*) = 1) p
WHERE p.tenant_id = t.tenant_id AND p.email = lower(t.name)
  AND t.scan_source_id IS NULL AND t.revoked_at IS NULL AND t.expires_at > now() AND NOT ('*' = ANY(t.scopes));
ALTER TABLE tenant_member FORCE ROW LEVEL SECURITY;
ALTER TABLE api_token FORCE ROW LEVEL SECURITY;

-- +goose Down
DROP INDEX IF EXISTS idx_api_token_expires;
DROP INDEX IF EXISTS idx_api_token_user;
ALTER TABLE api_token DROP COLUMN IF EXISTS user_id;
