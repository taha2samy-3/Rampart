-- +goose Up
-- Fixes two gaps in shipped migration 00058_scrub_secret_evidence.sql (H07, H08):
--   1. 00058 lifted FORCE ROW LEVEL SECURITY on occurrence only, leaving finding under FORCE RLS
--      so non-superuser migrations without app.tenant_id matched zero secret findings.
--   2. 00058 scrubbed only top-level JSON keys instead of recursively scrubbing nested objects/arrays.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION pg_temp.rampart_scrub_jsonb(val jsonb, drop_keys text[])
RETURNS jsonb
LANGUAGE sql
IMMUTABLE
AS $$
    SELECT CASE jsonb_typeof(val)
        WHEN 'object' THEN COALESCE(
            (SELECT jsonb_object_agg(e.key, pg_temp.rampart_scrub_jsonb(e.value, drop_keys))
             FROM jsonb_each(val) AS e(key, value)
             WHERE lower(e.key) <> ALL (drop_keys)),
            '{}'::jsonb
        )
        WHEN 'array' THEN COALESCE(
            (SELECT jsonb_agg(pg_temp.rampart_scrub_jsonb(elem, drop_keys))
             FROM jsonb_array_elements(val) AS elem),
            '[]'::jsonb
        )
        ELSE val
    END;
$$;
-- +goose StatementEnd

ALTER TABLE finding NO FORCE ROW LEVEL SECURITY;
ALTER TABLE occurrence NO FORCE ROW LEVEL SECURITY;

-- Secret findings: drop raw evidence completely and recursively drop credential/context keys from normalized.
UPDATE occurrence o
SET raw = NULL,
    normalized = CASE
        WHEN o.normalized IS NULL THEN NULL
        ELSE pg_temp.rampart_scrub_jsonb(
            o.normalized,
            ARRAY['secret', 'secret_value', 'secretvalue', 'match', 'line', 'raw', 'rawv2', 'raw_v2']
        )
    END
FROM finding f
WHERE f.id = o.finding_id
  AND f.tenant_id = o.tenant_id
  AND f.category = 'secret'
  AND (
      o.raw IS NOT NULL
      OR (o.normalized IS NOT NULL AND o.normalized::text ~* '"(secret|secret_value|secretvalue|match|line|raw|rawv2|raw_v2)"\s*:')
  );

-- Non-secret findings: recursively drop secret keys at any nesting depth in raw and normalized.
UPDATE occurrence
SET raw = pg_temp.rampart_scrub_jsonb(raw, ARRAY['secret', 'secret_value', 'secretvalue'])
WHERE raw IS NOT NULL
  AND raw::text ~* '"(secret|secret_value|secretvalue)"\s*:';

UPDATE occurrence
SET normalized = pg_temp.rampart_scrub_jsonb(normalized, ARRAY['secret', 'secret_value', 'secretvalue'])
WHERE normalized IS NOT NULL
  AND normalized::text ~* '"(secret|secret_value|secretvalue)"\s*:';

ALTER TABLE occurrence FORCE ROW LEVEL SECURITY;
ALTER TABLE finding FORCE ROW LEVEL SECURITY;

-- +goose Down
-- Removed secret evidence is intentionally not restored.
SELECT 1;
