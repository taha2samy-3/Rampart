-- +goose Up
-- expand-safe: idempotent backfill of existing package.purl_base inside JSONB location and nullable finding.purl_base; older binaries keep reading and writing valid rows.
-- Backfills package.purl_base inside occurrence.location and finding.location, and populates the indexed finding.purl_base
-- column from location->'package'->>'purl'.
--
-- Previously, internal/analyzer/client, internal/analyzer/matcher, internal/analysis (attach), and internal/ingest (stagedRecord)
-- omitted PackageLocation.PurlBase, and UpsertFindings never wrote finding.purl_base. As a result, ListInventoryComponents
-- (SBOM -> Packages Vulnerabilities column), ListPackageRisk (dependency graph), and purl: search missed analyzer findings.
--
-- Both occurrence and finding have FORCE ROW LEVEL SECURITY, so lift it inside this transaction just like 00058/00059.
ALTER TABLE occurrence NO FORCE ROW LEVEL SECURITY;
ALTER TABLE finding NO FORCE ROW LEVEL SECURITY;

UPDATE occurrence
SET location = jsonb_set(
    location,
    '{package,purl_base}',
    to_jsonb(
        regexp_replace(
            regexp_replace(
                split_part(split_part(location->'package'->>'purl', '#', 1), '?', 1),
                '@[^@/]+$',
                ''
            ),
            '^pkg:npm/@',
            'pkg:npm/%40'
        )
    )
)
WHERE jsonb_typeof(location->'package') = 'object'
  AND (location->'package'->>'purl') LIKE 'pkg:%'
  AND COALESCE(location->'package'->>'purl_base', '') = '';

UPDATE finding
SET location = jsonb_set(
    location,
    '{package,purl_base}',
    to_jsonb(
        regexp_replace(
            regexp_replace(
                split_part(split_part(location->'package'->>'purl', '#', 1), '?', 1),
                '@[^@/]+$',
                ''
            ),
            '^pkg:npm/@',
            'pkg:npm/%40'
        )
    )
)
WHERE jsonb_typeof(location->'package') = 'object'
  AND (location->'package'->>'purl') LIKE 'pkg:%'
  AND COALESCE(location->'package'->>'purl_base', '') = '';

UPDATE finding
SET purl_base = NULLIF(location->'package'->>'purl_base', '')
WHERE purl_base IS NULL
  AND jsonb_typeof(location->'package') = 'object'
  AND COALESCE(location->'package'->>'purl_base', '') <> '';

ALTER TABLE occurrence FORCE ROW LEVEL SECURITY;
ALTER TABLE finding FORCE ROW LEVEL SECURITY;

-- +goose Down
-- Derived from existing purl fields; safe to leave populated on downgrade.
SELECT 1;
