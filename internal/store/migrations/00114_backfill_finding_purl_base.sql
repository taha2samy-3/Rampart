-- +goose NO TRANSACTION
-- +goose Up
-- expand-safe: idempotent backfill of existing package.purl_base inside JSONB location and nullable finding.purl_base; older binaries keep reading and writing valid rows.
-- Backfills package.purl_base inside occurrence.location and finding.location, and populates the indexed finding.purl_base
-- column from location->'package'->>'purl'.
--
-- Previously, internal/analyzer/client, internal/analyzer/matcher, internal/analysis (attach), and internal/ingest (stagedRecord)
-- omitted PackageLocation.PurlBase, and UpsertFindings never wrote finding.purl_base. As a result, ListInventoryComponents
-- (SBOM -> Packages Vulnerabilities column), ListPackageRisk (dependency graph), and purl: search missed analyzer findings.
--
-- The previous version serves while this runs (D4), so it takes no lock on a table (D271): row-level security is forced on both, and
-- instead of lifting that with ALTER TABLE, which stops every reader until the end, it works as each tenant in turn. It commits
-- every 2000 rows, and looks only for rows that still need it, so a run that was cut off goes on where it stopped.
-- +goose StatementBegin
DO $$
DECLARE
    batch CONSTANT int := 2000;
    t uuid;
    ids uuid[];
    pos int;
BEGIN
    FOR t IN SELECT id FROM tenant ORDER BY id LOOP
        PERFORM set_config('app.tenant_id', t::text, false);

        ids := ARRAY(SELECT id FROM occurrence
                      WHERE tenant_id = t AND jsonb_typeof(location->'package') = 'object'
                        AND (location->'package'->>'purl') LIKE 'pkg:%'
                        AND COALESCE(location->'package'->>'purl_base', '') = '');
        FOR pos IN SELECT generate_series(1, cardinality(ids), batch) LOOP
            UPDATE occurrence
               SET location = jsonb_set(location, '{package,purl_base}', to_jsonb(
                       regexp_replace(regexp_replace(split_part(split_part(location->'package'->>'purl', '#', 1), '?', 1),
                           '@[^@/]+$', ''), '^pkg:npm/@', 'pkg:npm/%40')))
             WHERE id = ANY(ids[pos:pos + batch - 1])
               AND (location->'package'->>'purl') LIKE 'pkg:%' AND COALESCE(location->'package'->>'purl_base', '') = '';
            COMMIT;
        END LOOP;

        ids := ARRAY(SELECT id FROM finding
                      WHERE tenant_id = t AND jsonb_typeof(location->'package') = 'object'
                        AND ((location->'package'->>'purl') LIKE 'pkg:%' AND COALESCE(location->'package'->>'purl_base', '') = ''
                             OR purl_base IS NULL AND COALESCE(location->'package'->>'purl_base', '') <> ''));
        FOR pos IN SELECT generate_series(1, cardinality(ids), batch) LOOP
            -- The place and the column in one write of the row.
            UPDATE finding f
               SET location = jsonb_set(f.location, '{package,purl_base}', to_jsonb(b.base)), purl_base = COALESCE(f.purl_base, b.base)
              FROM (SELECT id, COALESCE(NULLIF(location->'package'->>'purl_base', ''),
                           regexp_replace(regexp_replace(split_part(split_part(location->'package'->>'purl', '#', 1), '?', 1),
                               '@[^@/]+$', ''), '^pkg:npm/@', 'pkg:npm/%40')) AS base
                      FROM finding WHERE id = ANY(ids[pos:pos + batch - 1]) FOR UPDATE) b
             WHERE f.id = b.id AND b.base <> '';
            COMMIT;
        END LOOP;
    END LOOP;
    PERFORM set_config('app.tenant_id', '', false);
END $$;
-- +goose StatementEnd

-- +goose Down
-- Derived from existing purl fields; safe to leave populated on downgrade.
SELECT 1;
