// Computes expected CVSS v4.0 scores with FIRST's reference calculator (files loaded unchanged).
const fs = require('fs'), vm = require('vm'), zlib = require('zlib');
// Usage: node hack/cvss4/gen.js DIR internal/domain/testdata   (DIR: the reference files, see tables.py)
const dir = process.argv[2], out = process.argv[3];
for (const f of ['metrics.js', 'cvss_lookup.js', 'max_composed.js', 'max_severity.js', 'cvss_score.js'])
  vm.runInThisContext(fs.readFileSync(dir + '/' + f, 'utf8'), { filename: f });
const base = ['AV','AC','AT','PR','UI','VC','VI','VA','SC','SI','SA'];
function score(sel) {
  const full = {};
  for (const k of Object.keys(expectedMetricOrder)) full[k] = sel[k] ?? 'X';
  return cvss_score(full, cvssLookup_global, maxSeverity, macroVector(full));
}
// 1. Every base vector, in the order of expectedMetricOrder's values; one byte per score (score*10).
const bytes = [];
(function walk(i, sel) {
  if (i === base.length) { bytes.push(Math.round(score(sel) * 10)); return; }
  for (const v of expectedMetricOrder[base[i]]) walk(i + 1, { ...sel, [base[i]]: v });
})(0, {});
fs.writeFileSync(out + '/cvss4_base_scores.bin.gz', zlib.gzipSync(Buffer.from(bytes), { level: 9 }));
// 2. Random vectors with threat, environmental and supplemental metrics (seeded, reproducible).
let seed = 20261222; const rnd = n => { seed = (seed * 1103515245 + 12345) % 2147483648; return (seed >>> 16) % n; };
const lines = [];
for (let n = 0; n < 2000; n++) {
  const sel = {}; const parts = ['CVSS:4.0'];
  for (const [k, vals] of Object.entries(expectedMetricOrder)) {
    let v;
    if (base.includes(k)) v = vals[rnd(vals.length)];
    else { v = vals[rnd(vals.length)]; if (rnd(3) === 0) v = 'X'; }
    sel[k] = v;
    if (v !== 'X') parts.push(k + ':' + v);
  }
  lines.push(parts.join('/') + ' ' + score(sel).toFixed(1));
}
fs.writeFileSync(out + '/cvss4_vectors.txt', '# Generated from FIRSTdotorg/cvss-v4-calculator@c5b0d409 (BSD-2-Clause) by hack/cvss4/gen.js. Do not edit.\n' + lines.join('\n') + '\n');
console.log('base vectors', bytes.length, 'random vectors', lines.length);
