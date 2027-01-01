-- +goose Up
-- expand-safe: adds a nullable column; older code neither reads nor writes it (D198).

-- What an identity provider's Secrets hold (the OIDC client secret, the SAML service provider's key pair), read by the
-- operator and sealed with the server's key (AES-256-GCM, the tenant's key, or the platform's for a cluster-wide
-- provider). Nothing readable is stored: the spec keeps only the Secret's name.
ALTER TABLE identity_provider ADD COLUMN sealed_secrets BYTEA;

-- +goose Down
ALTER TABLE identity_provider DROP COLUMN IF EXISTS sealed_secrets;
