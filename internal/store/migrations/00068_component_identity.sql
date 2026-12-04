-- +goose Up
-- docs/54 W7, D160: the identity of a component as its SBOM states it, and the internal packages of a tenant.
-- Expand-only (D124): every new column is nullable or has a default, so the previous binary's INSERT and SELECT still work.
-- A reader that does not emit these yet leaves them NULL: nothing is guessed.
ALTER TABLE sbom_component ADD COLUMN IF NOT EXISTS cpe TEXT;
ALTER TABLE sbom_component ADD COLUMN IF NOT EXISTS supplier TEXT;
ALTER TABLE sbom_component ADD COLUMN IF NOT EXISTS authors TEXT[];
ALTER TABLE sbom_component ADD COLUMN IF NOT EXISTS publisher TEXT;
ALTER TABLE sbom_component ADD COLUMN IF NOT EXISTS copyright TEXT;
ALTER TABLE sbom_component ADD COLUMN IF NOT EXISTS component_type TEXT;
ALTER TABLE sbom_component ADD COLUMN IF NOT EXISTS external_refs JSONB;

-- Tenant.spec.internalPackages: purl patterns. Written by the operator (rampart_system), as the rest of the row (D4).
-- Whether a component is internal is computed when it is read, from this list, so a change to the list applies at once to
-- every stored SBOM and no stale flag can let an internal package leave the cluster.
ALTER TABLE tenant ADD COLUMN IF NOT EXISTS internal_packages TEXT[] NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE tenant DROP COLUMN IF EXISTS internal_packages;
ALTER TABLE sbom_component DROP COLUMN IF EXISTS external_refs;
ALTER TABLE sbom_component DROP COLUMN IF EXISTS component_type;
ALTER TABLE sbom_component DROP COLUMN IF EXISTS copyright;
ALTER TABLE sbom_component DROP COLUMN IF EXISTS publisher;
ALTER TABLE sbom_component DROP COLUMN IF EXISTS authors;
ALTER TABLE sbom_component DROP COLUMN IF EXISTS supplier;
ALTER TABLE sbom_component DROP COLUMN IF EXISTS cpe;
