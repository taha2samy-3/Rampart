-- +goose Up
-- SCIM 2.0 (D235): the people and the groups an identity provider sends to a tenant.
CREATE TABLE scim_user (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    idp_id UUID NOT NULL REFERENCES identity_provider(id) ON DELETE CASCADE,
    user_name TEXT NOT NULL,
    external_id TEXT NOT NULL DEFAULT '',
    display_name TEXT NOT NULL DEFAULT '',
    name JSONB NOT NULL DEFAULT '{}',
    emails JSONB NOT NULL DEFAULT '[]',
    active BOOLEAN NOT NULL DEFAULT TRUE,
    user_id UUID REFERENCES app_user(id) ON DELETE SET NULL, -- the person, once they signed in
    deleted_at TIMESTAMPTZ, -- the provider deleted them: hidden from it, and still refused at the sign-in
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX idx_scim_user_name ON scim_user (tenant_id, idp_id, lower(user_name)) WHERE deleted_at IS NULL;
CREATE INDEX idx_scim_user_external ON scim_user (tenant_id, idp_id, external_id);
CREATE INDEX idx_scim_user_person ON scim_user (tenant_id, user_id);

CREATE TABLE scim_group (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    idp_id UUID NOT NULL REFERENCES identity_provider(id) ON DELETE CASCADE,
    display_name TEXT NOT NULL,
    external_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX idx_scim_group_name ON scim_group (tenant_id, idp_id, lower(display_name));

CREATE TABLE scim_group_member (
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    group_id UUID NOT NULL REFERENCES scim_group(id) ON DELETE CASCADE,
    scim_user_id UUID NOT NULL REFERENCES scim_user(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, scim_user_id)
);
CREATE INDEX idx_scim_group_member_user ON scim_group_member (scim_user_id);
CREATE INDEX idx_scim_group_member_tenant ON scim_group_member (tenant_id);

ALTER TABLE scim_user ENABLE ROW LEVEL SECURITY;
ALTER TABLE scim_user FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON scim_user USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());
ALTER TABLE scim_group ENABLE ROW LEVEL SECURITY;
ALTER TABLE scim_group FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON scim_group USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());
ALTER TABLE scim_group_member ENABLE ROW LEVEL SECURITY;
ALTER TABLE scim_group_member FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON scim_group_member USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

GRANT SELECT, INSERT, UPDATE, DELETE ON scim_user, scim_group, scim_group_member TO rampart_app, rampart_system;

-- When somebody last signed in to this tenant. app_user.last_login is of every tenant, and would tell one about another.
ALTER TABLE tenant_member ADD COLUMN last_sign_in_at TIMESTAMPTZ;
-- Both tables have FORCE ROW LEVEL SECURITY; see 00058 for why it is lifted inside this transaction.
ALTER TABLE tenant_member NO FORCE ROW LEVEL SECURITY;
ALTER TABLE session NO FORCE ROW LEVEL SECURITY;
UPDATE tenant_member m SET last_sign_in_at = (SELECT max(s.created_at) FROM session s WHERE s.tenant_id = m.tenant_id AND s.user_id = m.user_id);
ALTER TABLE tenant_member FORCE ROW LEVEL SECURITY;
ALTER TABLE session FORCE ROW LEVEL SECURITY;

-- +goose Down
ALTER TABLE tenant_member DROP COLUMN IF EXISTS last_sign_in_at;
DROP TABLE IF EXISTS scim_group_member;
DROP TABLE IF EXISTS scim_group;
DROP TABLE IF EXISTS scim_user;
