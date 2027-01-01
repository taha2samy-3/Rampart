-- +goose Up
-- expand-safe: adds a column with a default and a new RLS-protected table; older code reads neither (G3, D194).

-- The reusable workflows an Application resource trusts to build in isolation (spec.provenance.signerWorkflows):
-- a build signed by one of them on a GitHub-hosted runner is SLSA Build L3.
ALTER TABLE application ADD COLUMN provenance_signers TEXT[] NOT NULL DEFAULT '{}'
    CHECK (cardinality(provenance_signers) <= 20);

-- A verified SLSA provenance of an application's artifact. Only provenance that verified is kept: the bundle, so an
-- auditor can verify it again, and what was read from it. The level is the one the roots of trust gave when it was
-- verified, never one the provenance claims.
CREATE TABLE build_provenance (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    application_id UUID NOT NULL REFERENCES application(id) ON DELETE CASCADE,
    bundle_sha256 TEXT NOT NULL CHECK (bundle_sha256 ~ '^[0-9a-f]{64}$'),
    bundle TEXT NOT NULL CHECK (octet_length(bundle) <= 262144),
    artifact_digest TEXT NOT NULL CHECK (artifact_digest ~ '^sha256:[0-9a-f]{64}$'),
    artifact_name TEXT NOT NULL DEFAULT '' CHECK (length(artifact_name) <= 1024),
    level SMALLINT NOT NULL CHECK (level BETWEEN 1 AND 3),
    level_reason TEXT NOT NULL CHECK (length(level_reason) <= 1024),
    build_type TEXT NOT NULL CHECK (length(build_type) <= 1024),
    builder TEXT NOT NULL CHECK (length(builder) <= 1024),
    build_config TEXT NOT NULL DEFAULT '' CHECK (length(build_config) <= 1024),
    source_repository TEXT NOT NULL CHECK (length(source_repository) <= 1024),
    source_digest TEXT NOT NULL DEFAULT '' CHECK (length(source_digest) <= 128),
    source_ref TEXT NOT NULL DEFAULT '' CHECK (length(source_ref) <= 1024),
    runner_environment TEXT NOT NULL DEFAULT '' CHECK (length(runner_environment) <= 64),
    invocation TEXT NOT NULL DEFAULT '' CHECK (length(invocation) <= 1024),
    issuer_org TEXT NOT NULL CHECK (length(issuer_org) <= 256),
    signed_at TIMESTAMPTZ NOT NULL,
    verified_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    submitted_by TEXT NOT NULL DEFAULT '',
    -- The same bundle for the same artifact is one record: CI may send it again.
    UNIQUE (tenant_id, application_id, artifact_digest, bundle_sha256)
);
CREATE INDEX idx_build_provenance_recent ON build_provenance (tenant_id, application_id, signed_at DESC);
ALTER TABLE build_provenance ENABLE ROW LEVEL SECURITY;
ALTER TABLE build_provenance FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON build_provenance
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, DELETE ON build_provenance TO rampart_app, rampart_system;
    GRANT SELECT ON build_provenance TO rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS build_provenance;
ALTER TABLE application DROP COLUMN IF EXISTS provenance_signers;
