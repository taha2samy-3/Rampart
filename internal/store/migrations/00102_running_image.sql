-- +goose Up
-- expand-safe: adds a table and two indexes; older code neither reads nor writes them (D238).

-- Which workload runs which image, as the last look of a ClusterScanSource at the pods saw it. Rows of the look before are deleted.
CREATE TABLE running_image (
    tenant_id UUID NOT NULL REFERENCES tenant(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    workload_key TEXT NOT NULL,
    workload JSONB NOT NULL,
    container TEXT NOT NULL,
    reference TEXT NOT NULL,
    image_key TEXT NOT NULL, -- registry/repository: the key of an image asset (D10)
    digest TEXT NOT NULL DEFAULT '' CHECK (digest = '' OR digest ~ '^sha256:[0-9a-f]{64}$'),
    application_id UUID REFERENCES application(id) ON DELETE SET NULL,
    pods INTEGER NOT NULL,
    first_seen TIMESTAMPTZ NOT NULL,
    seen_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, source, workload_key, container, reference, digest)
);
CREATE INDEX running_image_source ON running_image (source, seen_at);
CREATE INDEX running_image_application ON running_image (tenant_id, application_id);
CREATE INDEX running_image_key ON running_image (tenant_id, image_key);
CREATE INDEX running_image_digest ON running_image (tenant_id, digest) WHERE digest <> '';
ALTER TABLE running_image ENABLE ROW LEVEL SECURITY;
ALTER TABLE running_image FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON running_image
    USING (tenant_id = current_tenant_id()) WITH CHECK (tenant_id = current_tenant_id());

-- From the digest of a running image to its build.
CREATE INDEX idx_build_provenance_digest ON build_provenance (tenant_id, artifact_digest);
CREATE INDEX idx_ingest_run_image_digest ON ingest_run (tenant_id, (context->>'image_digest')) WHERE context->>'image_digest' <> '';

-- +goose StatementBegin
DO $$
BEGIN
    GRANT SELECT, INSERT, UPDATE, DELETE ON running_image TO rampart_app, rampart_system;
    GRANT SELECT ON running_image TO rampart_ro;
EXCEPTION WHEN undefined_object THEN
    NULL;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP INDEX IF EXISTS idx_ingest_run_image_digest;
DROP INDEX IF EXISTS idx_build_provenance_digest;
DROP TABLE IF EXISTS running_image;
