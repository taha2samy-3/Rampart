-- +goose Up
-- expand-safe: indexes only; older code gives the same answers without the dropped index (D218).

-- cve:<id> on the finding list finds the ids first, here and in vulnerability_alias, and then the findings by
-- (tenant_id, vulnerability_id), the index idx_finding_tenant_vuln.
CREATE INDEX IF NOT EXISTS idx_vulnerability_id_upper ON vulnerability (upper(id) text_pattern_ops);

-- Row-level security never let the application's role use this one: upper() is not leakproof, so only tenant_id reached
-- the index and every finding of the tenant was read. It only slowed down each write.
DROP INDEX IF EXISTS idx_finding_tenant_vuln_upper;

-- +goose Down
CREATE INDEX IF NOT EXISTS idx_finding_tenant_vuln_upper ON finding (tenant_id, upper(vulnerability_id) text_pattern_ops)
    WHERE vulnerability_id IS NOT NULL;
DROP INDEX IF EXISTS idx_vulnerability_id_upper;
