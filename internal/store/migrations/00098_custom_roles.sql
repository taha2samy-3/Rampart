-- +goose Up
-- CustomRole (D234): a built-in role and permissions added to it, named by a binding as custom:<name>.
-- expand-safe: widens the kind CHECK of policy_object and the role CHECK of access_binding; the old binary writes neither the new
-- kind nor the new roles, and a role it does not know gives nothing.
ALTER TABLE policy_object DROP CONSTRAINT IF EXISTS policy_object_kind_check;
ALTER TABLE policy_object ADD CONSTRAINT policy_object_kind_check CHECK (
    kind IN ('sla', 'risk', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'report_ingest', 'access_binding', 'automation_policy', 'exception', 'custom_role')
);

-- The check was written when a binding was for one application. A binding on the whole tenant may be admin since D48's
-- second half (migration 00024), and the table still refused it.
ALTER TABLE access_binding DROP CONSTRAINT IF EXISTS access_binding_role_check;
ALTER TABLE access_binding ADD CONSTRAINT access_binding_role_check CHECK (
    role IN ('viewer', 'triager', 'maintainer', 'owner') OR (role = 'admin' AND tenant_scope) OR role ~ '^custom:[a-z0-9]([-a-z0-9.]*[a-z0-9])?$'
);

-- +goose Down
DELETE FROM access_binding WHERE role NOT IN ('viewer', 'triager', 'maintainer', 'owner');
ALTER TABLE access_binding DROP CONSTRAINT IF EXISTS access_binding_role_check;
ALTER TABLE access_binding ADD CONSTRAINT access_binding_role_check CHECK (role IN ('viewer', 'triager', 'maintainer', 'owner'));

DELETE FROM policy_object WHERE kind = 'custom_role';
ALTER TABLE policy_object DROP CONSTRAINT IF EXISTS policy_object_kind_check;
ALTER TABLE policy_object ADD CONSTRAINT policy_object_kind_check CHECK (
    kind IN ('sla', 'risk', 'compliance', 'parser', 'external_analyzer', 'sbom_analyzer', 'external_tracker', 'license_group', 'package_registry', 'component_policy', 'report_ingest', 'access_binding', 'automation_policy', 'exception')
);
