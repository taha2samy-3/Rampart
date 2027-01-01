-- +goose Up
-- expand-safe: indexes only; older code reads the same columns and gains the same plans (D219).
--
-- The finding list takes a page in the order of a column and the id. Each index holds a filter's column, then that order, so
-- the page is read from the index as it is instead of being sorted out of every match. Three of them take the place of an index
-- on the first columns alone.
CREATE INDEX IF NOT EXISTS idx_finding_list_score ON finding (tenant_id, risk_score DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_finding_list_app ON finding (tenant_id, application_id, risk_score DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_finding_list_rule ON finding (tenant_id, rule_id, risk_score DESC, id DESC);
-- first_seen never changes, so this one costs an insert and no update.
CREATE INDEX IF NOT EXISTS idx_finding_list_age ON finding (tenant_id, first_seen DESC, id DESC);

DROP INDEX IF EXISTS idx_finding_tenant_risk_score;
DROP INDEX IF EXISTS idx_finding_tenant_app;
DROP INDEX IF EXISTS idx_finding_tenant_rule;

-- +goose Down
CREATE INDEX IF NOT EXISTS idx_finding_tenant_rule ON finding (tenant_id, rule_id);
CREATE INDEX IF NOT EXISTS idx_finding_tenant_app ON finding (tenant_id, application_id);
CREATE INDEX IF NOT EXISTS idx_finding_tenant_risk_score ON finding (tenant_id, risk_score DESC);

DROP INDEX IF EXISTS idx_finding_list_age;
DROP INDEX IF EXISTS idx_finding_list_rule;
DROP INDEX IF EXISTS idx_finding_list_app;
DROP INDEX IF EXISTS idx_finding_list_score;
