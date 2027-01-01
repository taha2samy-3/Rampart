-- +goose Up
-- expand-safe: adds nullable columns only. NULL means that the day was counted before these columns existed (docs/16 D221).
ALTER TABLE tenant_snapshot
    ADD COLUMN IF NOT EXISTS components_direct INT,
    ADD COLUMN IF NOT EXISTS components_vulnerable INT,
    ADD COLUMN IF NOT EXISTS license_groups JSONB;

-- +goose Down
ALTER TABLE tenant_snapshot
    DROP COLUMN IF EXISTS license_groups,
    DROP COLUMN IF EXISTS components_vulnerable,
    DROP COLUMN IF EXISTS components_direct;
