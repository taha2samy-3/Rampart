// Compares the types the UI is written with against what the API sends (D209). For every get/post/patch<T>('/api/v1/...')
// in src, the properties of T are looked up in the response schema of that operation, which hack/openapi-schemas writes
// from the Go code. It fails when the UI reads a field that is never sent, takes for granted one that may be absent or
// null, or calls an operation that does not exist. Run from web/; --all also lists the fields the UI has no type for.
import { createRequire } from 'node:module';
const ts = createRequire(process.cwd() + '/')('typescript');
import { readFileSync } from 'node:fs';
const cfg = ts.getParsedCommandLineOfConfigFile('tsconfig.json', {}, { ...ts.sys, onUnRecoverableConfigFileDiagnostic: (d) => { throw d; } }) ;
const spec = JSON.parse(readFileSync('../internal/query/openapi.json', 'utf8'));
const prog = ts.createProgram(cfg.fileNames, cfg.options), ck = prog.getTypeChecker();
const S = (s) => { while (s?.$ref) s = spec.components.schemas[s.$ref.split('/').pop()]; if (s?.allOf?.length === 1) return S(s.allOf[0]); return s ?? {}; };
const out = new Set(); let calls = 0; const unmatched = [];
const strip = (t) => ck.getNonNullableType(t);
function cmp(t, s, where, seen = new Set()) {
  t = strip(t); s = S(s);
  if (s.oneOf) return;
  if (s.type === 'array') { const e = ck.isArrayType(t) ? ck.getTypeArguments(t)[0] : null; if (e) cmp(e, s.items, where + '[]', seen); else if (!(t.flags & ts.TypeFlags.Any)) out.add(`${where} | SHAPE | API sends an array, UI has ${ck.typeToString(t)}`); return; }
  if (!s.properties || seen.has(s)) return; seen = new Set(seen).add(s);
  if (t.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown | ts.TypeFlags.Void)) return;
  const ui = new Map(ck.getPropertiesOfType(t).map((p) => [p.name, p]));
  if (ck.isArrayType(t)) { out.add(`${where} | SHAPE | API sends an object, UI has an array`); return; }
  const n = where + " :: " + ck.typeToString(t).replaceAll("|", "or").slice(0, 40);
  for (const k of Object.keys(s.properties)) if (!ui.has(k)) out.add(`${n} | UI lacks | ${k}`);
  for (const [k, p] of ui) {
    if (!(k in s.properties)) { out.add(`${n} | API never sends | ${k}${p.flags & ts.SymbolFlags.Optional ? ' (optional)' : ' (REQUIRED)'}`); continue; }
    if (!(p.flags & ts.SymbolFlags.Optional) && !(s.required ?? []).includes(k)) out.add(`${n} | may be absent, UI says always there | ${k}`);
    const pt = ck.getTypeOfSymbol(p), a = S(s.properties[k]);
    if ((s.properties[k].nullable || a.nullable) && !ck.typeToString(pt, undefined, ts.TypeFormatFlags.NoTruncation).includes('null')) out.add(`${n} | may be null, UI does not say | ${k}`);
    cmp(pt, s.properties[k], `${where}.${k}`, seen);
  }
}
const paths = Object.keys(spec.paths).map((p) => [p, new RegExp('^' + p.replace(/\{[^}]+\}/g, '[^/]+') + '$')]);
for (const f of prog.getSourceFiles()) { if (!f.fileName.includes('/src/') || /test|schema\.d/.test(f.fileName)) continue;
  const v = (n) => { ts.forEachChild(n, v);
    if (!ts.isCallExpression(n) || !ts.isIdentifier(n.expression) || !['get', 'post', 'patch', 'del', 'put'].includes(n.expression.text) || !n.typeArguments) return;
    const a = n.arguments[0]; if (!a) return;
    let p = ts.isTemplateExpression(a) ? a.head.text + a.templateSpans.map((s) => (/\?|qs|query|suffix/i.test(s.expression.getText()) ? '' : 'X') + s.literal.text).join('') : ts.isStringLiteralLike(a) ? a.text : null;
    if (!p?.startsWith('/api/v1/')) return; p = p.split('?')[0];
    const loose = new RegExp('^' + p.split('/').map((x) => (x === 'X' ? '[^/]+' : x)).join('/') + '$');
    const hit = paths.find(([q]) => q === p) ?? paths.find(([, r]) => r.test(p)) ?? paths.find(([q]) => loose.test(q)); const m = { del: 'delete' }[n.expression.text] ?? n.expression.text;
    const op = hit && spec.paths[hit[0]][m]; if (!op) { unmatched.push(m + ' ' + p); return; } calls++;
    const ok = Object.entries(op.responses).find(([c, r]) => c[0] === '2' && r.content?.['application/json']); if (!ok) return;
    cmp(ck.getTypeFromTypeNode(n.typeArguments[0]), ok[1].content['application/json'].schema, `${m} ${hit[0]}`); };
  v(f); }
const lacks = [...out].filter((l) => l.includes('| UI lacks |')).sort();
const wrong = [...out].filter((l) => !l.includes('| UI lacks |')).sort();
if (process.argv.includes('--all')) console.log(lacks.join('\n'));
if (wrong.length || unmatched.length) {
  console.error('The types of the UI say something the API does not send:');
  for (const l of [...wrong, ...unmatched.map((u) => `${u} | no such operation in the API document`)]) console.error(`  - ${l}`);
  process.exit(1);
}
console.log(`types:check ok (${calls} calls compared; ${lacks.length} fields the API sends have no type in the UI: --all lists them)`);
