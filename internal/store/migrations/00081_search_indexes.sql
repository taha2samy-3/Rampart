-- +goose Up
-- expand-safe: indexes only; older code reads the same columns and gains the same plans (D197).

-- rule:<id> on the finding list read every finding of the tenant: no index held rule_id.
CREATE INDEX IF NOT EXISTS idx_finding_tenant_rule ON finding (tenant_id, rule_id);

-- cve:<id> compares without case (a GHSA id is mixed case, people type cve-…). The comparison is on upper(), and these
-- indexes hold upper() with text_pattern_ops, which serves both = and a LIKE 'prefix%'.
CREATE INDEX IF NOT EXISTS idx_finding_tenant_vuln_upper ON finding (tenant_id, upper(vulnerability_id) text_pattern_ops)
    WHERE vulnerability_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_vulnerability_alias_upper ON vulnerability_alias (upper(alias) text_pattern_ops);
CREATE INDEX IF NOT EXISTS idx_vulnerability_alias_vuln_upper ON vulnerability_alias (upper(vulnerability_id) text_pattern_ops);

-- +goose Down
DROP INDEX IF EXISTS idx_vulnerability_alias_vuln_upper;
DROP INDEX IF EXISTS idx_vulnerability_alias_upper;
DROP INDEX IF EXISTS idx_finding_tenant_vuln_upper;
DROP INDEX IF EXISTS idx_finding_tenant_rule;
