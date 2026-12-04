-- +goose Up
-- docs/54 W6, docs/16 D158: the SPDX reading of a component's licences, beside the raw strings the reader gave (kept in
-- `licenses`). license_expression is one valid SPDX expression for all of a component's entries, or NULL when any entry is
-- not recognised; license_ids are the SPDX licence ids it names. Nullable and defaulted: the old binary's INSERT still works.
-- Rows stored before this migration keep NULL and '{}' until their SBOM is stored again; the API reads the raw strings, so
-- what it shows does not depend on it.
ALTER TABLE sbom_component ADD COLUMN IF NOT EXISTS license_expression TEXT;
ALTER TABLE sbom_component ADD COLUMN IF NOT EXISTS license_ids TEXT[] NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE sbom_component DROP COLUMN IF EXISTS license_ids;
ALTER TABLE sbom_component DROP COLUMN IF EXISTS license_expression;
