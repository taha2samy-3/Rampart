import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const specPath = join(process.cwd(), '..', 'internal', 'query', 'openapi.json');
const schemaPath = join(process.cwd(), 'src', 'api', 'schema.d.ts');

const spec = JSON.parse(readFileSync(specPath, 'utf8'));
const schema = readFileSync(schemaPath, 'utf8');

const missing = [];
for (const p of Object.keys(spec.paths ?? {})) {
  if (!schema.includes(`"${p}"`)) {
    missing.push(p);
  }
}

if (missing.length > 0) {
  console.error('OpenAPI drift detected: paths in internal/query/openapi.json missing from web/src/api/schema.d.ts:');
  for (const p of missing) console.error(`  - ${p}`);
  process.exit(1);
}
console.log(`openapi:check ok (${Object.keys(spec.paths ?? {}).length} paths synced)`);
