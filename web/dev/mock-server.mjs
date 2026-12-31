// Dev mock of the Rampart HTTP contract. No dependencies.
//   node dev/mock-server.mjs            (port 8099)
// Scenarios: loggedout | empty | populated | error
//   MOCK_SCENARIO=empty node dev/mock-server.mjs
//   curl 'http://127.0.0.1:8099/__mock/scenario?set=populated'   (also via the Vite proxy)
import http from 'node:http';
import { readFileSync } from 'node:fs';

// The roles and permissions of the server; a test in internal/query keeps the file equal to them.
const ROLES = JSON.parse(readFileSync(new URL('../src/test/roles.json', import.meta.url), 'utf8'));

// A sync asked for on the Feeds page: each feed runs for 20 s, one after another, NVD last, as the server does it.
let feedRound = null;
const FEED_PROGRESS = { osv: { part: 'Maven', number: 3, parts: 6, records: 31000 }, nvd: { records: 124000, total: 250412 } };
const FEED_TOOK = { cisa_kev: 2_000, first_epss: 14_000, osv: 540_000, nvd: 2_460_000 };
function withFeedRound(body) {
  const order = ['cisa_kev', 'first_epss', 'osv', 'nvd'].filter((n) => !feedRound?.only || feedRound.only === n);
  const now = feedRound ? Math.floor((Date.now() - feedRound.at) / 20_000) : order.length;
  for (const f of body.items) {
    f.last_attempt = f.last_sync;
    f.duration_ms = FEED_TOOK[f.name];
    const i = order.indexOf(f.name);
    if (!feedRound || i < 0) {
      // not in a round
    } else if (i < now) f.last_sync = f.last_attempt = new Date(feedRound.at + (i + 1) * 20_000).toISOString();
    else if (i === now) Object.assign(f, { status: 'syncing', started_at: new Date(feedRound.at + i * 20_000).toISOString(), ...FEED_PROGRESS[f.name] && { progress: FEED_PROGRESS[f.name] } });
    else Object.assign(f, { status: 'queued', queue_position: i - now });
    if (f.status === 'success') f.next_sync = new Date(Date.parse(f.last_sync) + 21_600_000).toISOString();
  }
  return body;
}

const PORT = Number(process.env.MOCK_PORT ?? 8099);
let scenario = process.env.MOCK_SCENARIO ?? 'populated';
const ticketsAsked = new Set();
const ticketsLinked = new Map(); // finding -> the key of the ticket somebody linked, or '' after it was taken off
const ticketHas = new Map(); // id of a ticket -> who has it. Robin Park until somebody gives it to another one
let trackerTried = false, ticketsDecided = false; // what somebody decided on the Ticketing page
const ended = new Set(); // sessions and tokens that somebody ended
let dataMode = scenario === 'loggedout' ? 'populated' : scenario;
let tenantSlug = 'acme';
const SCENARIOS = ['loggedout', 'empty', 'populated', 'error'];
const TENANTS = [
  { id: '0a1b2c3d-0000-4000-8000-000000000001', slug: 'acme', name: 'Acme' },
  { id: '0a1b2c3d-0000-4000-8000-000000000002', slug: 'globex', name: 'Globex' },
];
// Automation policies (D228): one enforced, one simulated, one refused.
const NO_RESULTS = { simulated: 0, applied: 0, nothing_to_change: 0, refused: 0, error: 0 };
const AUTOMATION = [
  { origin: 'cluster', name: 'test-code', ref: 'cluster:test-code', in_force: true, results: { ...NO_RESULTS, applied: 3, refused: 1, last_match_at: '2026-12-23T09:12:00Z' },
    spec: { mode: 'enforce', triggers: ['finding.created'], description: 'Test code is never shipped to a customer.', condition: 'finding.category == "sast" && finding.file.startsWith("test/")',
      actions: { setState: { state: 'out_of_scope', note: 'Test code, not shipped' }, addTags: ['test-code'] } } },
  { origin: 'tenant', namespace: 'payments', name: 'low-without-fix', ref: 'payments/low-without-fix', in_force: true, results: { ...NO_RESULTS, simulated: 41, last_match_at: '2026-12-23T09:12:00Z' },
    spec: { mode: 'simulate', triggers: ['finding.created', 'finding.updated'], condition: 'finding.severity == "medium" && finding.fixed_version == "" && !finding.kev && app.internet_facing == false',
      actions: { setSeverity: { severity: 'low', reason: 'No fix exists and the application is internal' } } } },
  { origin: 'tenant', namespace: 'payments', name: 'leaked-secrets', ref: 'payments/leaked-secrets', in_force: true, results: { ...NO_RESULTS, applied: 2, last_match_at: '2026-12-23T09:12:00Z' },
    spec: { mode: 'enforce', triggers: ['finding.created', 'finding.reopened'], description: 'A leaked credential stops the build and is announced.', condition: 'finding.category == "secret"',
      actions: { notify: { connectors: ['slack-appsec'], message: 'Rotate the credential today' }, failGate: { reason: 'No new secrets in this product' } } } },
  { origin: 'tenant', namespace: 'payments', name: 'secrets-to-platform', ref: 'payments/secrets-to-platform', in_force: false, results: NO_RESULTS, error: 'condition: undefined field categry',
    spec: { mode: 'enforce', condition: 'finding.categry == "secret"', actions: { setOwner: 'platform@acme.example' } } },
];
// Exceptions (D231): one in force, one that waits, one that matches too much.
// Reports asked for from object storage (internal/query/report_ingests.go).
const REPORT_INGESTS = () => [
  { name: 'nightly-code-scan', namespace: 'payments', application: 'payments-api', parser: 'sarif', object_key: 'tenants/acme/nightly/payments-api.sarif', state: 'started', run_id: RUNS[4].id, run_status: 'completed', updated_at: RUNS[4].created_at },
  { name: 'image-inventory', namespace: 'payments', application: 'payments-api', parser: 'cyclonedx', object_key: 'tenants/acme/images/api-2.14.0.cdx.json', state: 'started', run_id: RUNS[3].id, run_status: 'completed_with_errors', updated_at: RUNS[3].created_at },
  { name: 'penetration-test', namespace: 'security', application: 'customer-portal', parser: 'generic', object_key: 'tenants/acme/manual/2026-12.json', state: 'waiting', reason: 'ObjectNotFound', message: 'no object under this key', updated_at: new Date(Date.now() - 9 * 60e3).toISOString() },
  { name: 'old-export', namespace: 'security', application: 'customer-portal', parser: 'sarif', object_key: 'exports/portal.sarif', state: 'refused', reason: 'ObjectOutsideTenant', message: 'objectKey must lie under tenants/acme/', updated_at: new Date(Date.now() - 5 * 3600e3).toISOString() },
];
const CLUSTER_SOURCES = [
  { name: 'cluster-scanners', cluster: 'prod-eu', interval: '5m0s', running_images: true, checked_at: new Date(Date.now() - 140e3).toISOString(), resources: [
    { resource: 'vulnerabilityreports.aquasecurity.github.io', parser: 'trivyoperator', workloads: 18, reports: 27, read_at: new Date(Date.now() - 52 * 60e3).toISOString() },
    { resource: 'configauditreports.aquasecurity.github.io', parser: 'trivyoperator', workloads: 18, reports: 18, read_at: new Date(Date.now() - 26 * 3600e3).toISOString() },
    { resource: 'policyreports.wgpolicyk8s.io', parser: 'policyreport', workloads: 0, reports: 0, reason: 'NotInCluster' },
  ] },
];

const RUNNING = [
  { workload: { cluster: 'prod-eu', namespace: 'payments', apiVersion: 'apps/v1', kind: 'Deployment', name: 'checkout' }, container: 'web', reference: 'ghcr.io/acme/checkout:2.14.1', digest: 'sha256:09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e', pods: 6, source: 'cluster-scanners', first_seen: new Date(Date.now() - 3 * 86400e3).toISOString(), seen_at: new Date(Date.now() - 140e3).toISOString(),
    build: { verified: true, level: 3, repository: 'https://github.com/acme/checkout', commit: '2f28d66fec4786d7e0fe6e549407932b73435b81', ref: 'refs/heads/main', at: new Date(Date.now() - 3.1 * 86400e3).toISOString() } },
  { workload: { cluster: 'prod-eu', namespace: 'payments', apiVersion: 'batch/v1', kind: 'CronJob', name: 'settlement-report-generator' }, container: 'job', reference: 'ghcr.io/acme/settlement-report-generator:2026-12-01', digest: 'sha256:5b8e4131aafbac111d3404970ccc0a936f77654bba5f691e09e70fd99387e52b', pods: 1, source: 'cluster-scanners', first_seen: new Date(Date.now() - 21 * 86400e3).toISOString(), seen_at: new Date(Date.now() - 140e3).toISOString(),
    build: { verified: false, repository: 'git@gitlab.acme.example:payments/settlement.git', commit: '81c0ffee4786d7e0fe6e549407932b73435b8100', ref: 'main', at: new Date(Date.now() - 22 * 86400e3).toISOString() } },
  { workload: { cluster: 'prod-eu', namespace: 'payments', apiVersion: 'apps/v1', kind: 'StatefulSet', name: 'ledger-cache' }, container: 'redis', reference: 'docker.io/library/redis:7.2', digest: 'sha256:c41131aafbac111d3404970ccc0a936f77654bba5f691e09e70fd99387e52be0', pods: 3, source: 'cluster-scanners', first_seen: new Date(Date.now() - 88 * 86400e3).toISOString(), seen_at: new Date(Date.now() - 140e3).toISOString() },
];

const EXCEPTIONS = [
  { namespace: 'payments', name: 'internal-admin', ref: 'payments/internal-admin', status: 'approved', acceptance_id: 'ra-34', findings: 14, held: 12, approver: 'user:boss@acme.example', decided_at: '2026-12-20T10:00:00Z', checked_at: '2026-12-23T09:12:00Z',
    spec: { condition: 'finding.severity == "low" && !app.internet_facing', justification: 'The admin tools are reachable only over the VPN, and a rewrite is planned', owner: 'sara.ahmed@acme.example', expiresAt: '2027-03-01T00:00:00Z', onExpiry: 'reactivate', maxFindings: 100 } },
  { namespace: 'payments', name: 'legacy-crypto', ref: 'payments/legacy-crypto', status: 'pending', acceptance_id: 'ra-35', findings: 3, held: 0, checked_at: '2026-12-23T09:12:00Z',
    spec: { condition: 'finding.rule_id == "weak-hash" && finding.file.startsWith("legacy/")', justification: 'The legacy module is switched off in January', owner: 'omar@acme.example', expiresAt: '2027-01-31T00:00:00Z', onExpiry: 'notify_only', maxFindings: 20 } },
  { namespace: 'payments', name: 'base-image', ref: 'payments/base-image', status: 'refused', findings: 0, held: 0, checked_at: '2026-12-23T09:12:00Z', problem: '412 findings match the condition, and maxFindings is 100: nothing was accepted. Narrow the condition, or raise maxFindings',
    spec: { condition: 'finding.fixed_version == ""', justification: 'Nothing to upgrade to', owner: 'sara.ahmed@acme.example', expiresAt: '2027-02-01T00:00:00Z', onExpiry: 'reactivate', maxFindings: 100 } },
];
const automationMatches = (ref) => {
  const p = AUTOMATION.find((a) => a.ref === ref);
  if (!p) return [];
  const mode = p.spec.mode;
  return ['SQL built from a request parameter', 'Weak hash used for a cache key', 'Hard-coded address of a test server', 'Path built from user input in a fixture helper with a long name'].map((title, i) => ({
    finding_id: `f-${i + 1}`, title, severity: ['critical', 'medium', 'low', 'high'][i], state: mode === 'enforce' ? 'out_of_scope' : 'open', application: 'payments-api', mode,
    outcome: mode !== 'enforce' ? 'simulated' : i === 3 ? 'refused' : 'applied', detail: mode === 'enforce' && i === 3 ? 'the finding is already decided: not_affected' : undefined, matched_at: '2026-12-23T09:12:00Z' }));
};
const LOGIN_METHODS = JSON.parse(process.env.MOCK_METHODS ?? '[{"id":"default","name":"Default SSO","type":"oidc"}]');

// Ingest runs (internal/query/runs.go RunView), newest first.
const RUN_STATS = (parsed, created, updated, untouched, reactivated, closed, record_errors = 0) => ({ parsed, created, updated, untouched, reactivated, closed, record_errors, weak_fingerprints: 0 });
const RUNS = [
  { id: '01a1ceb5-a47c-7484-8fee-7915eba6176d', status: 'merging', created_at: new Date(Date.now() - 40_000).toISOString(), scanner_family: 'sarif', format: 'sarif', track: 'main', stats: RUN_STATS(0, 0, 0, 0, 0, 0), context: { repository: 'github.com/acme/shop', branch: 'main', commit: '9f2c1a8d3e', build_id: '4821' }, scanners: ['semgrep'], ephemeral: false },
  { id: '01a1ceb4-1c02-7a11-9d3b-2a8e5f0c7e44', status: 'completed', created_at: new Date(Date.now() - 3_600_000).toISOString(), scanner_family: 'sarif', format: 'sarif', track: 'pr/412', stats: RUN_STATS(31, 2, 0, 29, 0, 0), context: { repository: 'github.com/acme/shop', branch: 'refs/pull/412/merge', commit: '5be07c1a99' }, scanners: ['trivy'], ephemeral: true },
  { id: '01a1ceb3-77aa-7b90-8e41-0c3d9a6b2f10', status: 'failed', error: 'sha256_mismatch', created_at: new Date(Date.now() - 7_200_000).toISOString(), scanner_family: 'sarif', format: 'sarif', track: 'main', stats: RUN_STATS(0, 0, 0, 0, 0, 0), context: { repository: 'github.com/acme/billing', branch: 'main', commit: 'c0ffee1234' }, scanners: ['gitleaks'], ephemeral: false },
  { id: '01a1ceb2-0d19-7c55-a2f6-6b14e7d3a001', status: 'completed_with_errors', created_at: new Date(Date.now() - 86_400_000).toISOString(), scanner_family: 'cyclonedx', format: 'cyclonedx', track: 'main', stats: RUN_STATS(214, 9, 3, 198, 1, 4, 2), context: { image_ref: 'registry.acme.example/shop/api:2.14.0', environment: 'production' }, scanners: ['syft'], ephemeral: false, error: 'record_errors', has_report: true, record_error_list: [{ where: 'Vulnerabilities 41', message: 'the record does not have the shape this tool writes (json: cannot unmarshal string into Go struct field vuln.CVSS of type object)' }, { where: 'Vulnerabilities 97', message: 'the record does not have the shape this tool writes (json: cannot unmarshal number into Go struct field vuln.Severity of type string)' }] },
  { id: '01a1ceb1-5e3b-7d02-b7c8-91f0a2e48c33', status: 'completed', created_at: new Date(Date.now() - 3 * 86_400_000).toISOString(), scanner_family: 'sarif', format: 'sarif', track: 'main', stats: RUN_STATS(48, 4, 1, 43, 0, 2), context: { repository: 'github.com/acme/shop', branch: 'main', commit: '3a77d90b12' }, scanners: ['semgrep'], ephemeral: false },
];
RUNS.forEach((r, i) => { r.application_id = `a0000001-0000-4000-8000-00000000000${i === 2 ? 2 : 1}`; });
Object.assign(RUNS[3], { scanner_version: '1.18.1', scan_finished: new Date(Date.now() - 86_400_000 - 240_000).toISOString() });

// Applications and the overview (internal/query/overview.go).
const bands = (critical, high, medium, low) => ({ critical, high, medium, low });
const day = (n) => new Date(Date.now() - n * 86_400_000).toISOString();
const APP_ROWS = [
  { id: 'a0000001-0000-4000-8000-000000000001', slug: 'checkout', name: 'Checkout', business_criticality: 'critical', internet_facing: true, open: bands(3, 6, 4, 2), risk_score: 1000, exposure_count: 9, sla_breached: 4, last_scan: day(0.1) },
  { id: 'a0000001-0000-4000-8000-000000000002', slug: 'billing', name: 'Billing', business_criticality: 'high', internet_facing: false, open: bands(0, 3, 5, 1), risk_score: 650, exposure_count: 3, sla_breached: 1, last_scan: day(2) },
  { id: 'a0000001-0000-4000-8000-000000000003', slug: 'search', name: 'Search', business_criticality: 'medium', internet_facing: true, open: bands(0, 1, 2, 4), risk_score: 640, exposure_count: 1, sla_breached: 0, last_scan: day(21) },
  { id: 'a0000001-0000-4000-8000-000000000004', slug: 'ledger', name: 'Ledger', business_criticality: 'high', internet_facing: false, open: bands(0, 0, 0, 0), risk_score: 0, exposure_count: 0, sla_breached: 0 },
];
const OVERVIEW = () => ({
  changes: { since: day(1), new: 14, reopened: 2, fixed: 9 },
  open: bands(3, 10, 11, 7),
  overdue_total: 5,
  overdue: [
    { id: 'f0000000-0000-4000-8000-000000000001', title: 'Hard-coded JWT signing secret', band: 'critical', due: day(9), app_slug: 'checkout', app_name: 'Checkout' },
    { id: 'f0000000-0000-4000-8000-000000000002', title: 'SQL injection in order search', band: 'critical', due: day(4), app_slug: 'checkout', app_name: 'Checkout' },
    { id: 'f0000000-0000-4000-8000-000000000003', title: 'Server-side request forgery in webhook fetch', band: 'high', due: day(2), app_slug: 'billing', app_name: 'Billing' },
  ],
  sla: { within: 41, late: 7, breached: 5, adherence: 41 / 53 },
  posture_score: 759,
  posture_loss: { open_findings: 167, deadlines: 34, not_scanned: 40 },
  top_apps: APP_ROWS.filter((a) => a.risk_score > 0),
  coverage_gaps: [APP_ROWS[2], APP_ROWS[3]],
});

const BAND_BASE = { critical: 600, high: 400, medium: 200, low: 80, info: 10 };
const F = {
  KEV: [300, 'Vulnerability listed in CISA Known Exploited Vulnerabilities catalog'],
  EPSS_HIGH: [150, 'EPSS exploitation probability is >= 50%'],
  EPSS_MODERATE: [60, 'EPSS exploitation probability is >= 10%'],
  SECRET_VERIFIED: [250, 'Secret credential verified live against upstream provider'],
  INTERNET_FACING: [100, 'Asset or application is internet-facing'],
  SENSITIVE_DATA: [80, 'Handles PCI, PII or PHI'],
  PRODUCTION_ENV: [60, 'Runs in a production environment'],
  FIX_AVAILABLE: [20, 'A fixed version is available'],
  AGING_DEBT: [30, 'Open longer than the age threshold'],
  UNREACHABLE: [-200, 'Vulnerable code is not reachable'],
  COMPENSATING_CONTROL: [-80, 'A compensating control is in place'],
};
// What the registries say of the packages above (D263): newer versions, one that is the newest, and one that no registry has.
const NEWEST = {
  'pkg:npm/express-fileupload@1.4.0': { fixed: '1.4.1', latest_version: '1.5.2', outdated: 'minor', out: 160 },
  'pkg:npm/multer@1.4.4': { fixed: '2.1.0', latest_version: '2.1.1', outdated: 'major', out: 95 },
  'pkg:golang/golang.org/x/net@0.12.0': { fixed: '0.17.0', latest_version: 'v0.48.0', outdated: 'minor', out: 20 },
  'pkg:npm/lodash@4.17.20': { fixed: '4.17.21', latest_version: '4.17.21', outdated: 'patch', out: 2100 },
  'pkg:npm/semver@7.3.2': { fixed: '7.5.2', latest_version: '7.7.3', outdated: 'minor', out: 70 },
  'pkg:npm/minimist@1.2.5': { fixed: '1.2.6', latest_version: '1.2.8', outdated: 'patch', out: 1400 },
  'pkg:npm/left-pad@1.3.0': { latest_version: '1.3.0', outdated: 'current', out: 3100 },
  'pkg:deb/debian/xz-utils@5.6.0': { fixed: '5.6.1+really5.4.5-1' },
};
const newestOf = (purl) => {
  const { out, ...known } = NEWEST[purl] ?? {};
  delete known.fixed;
  const ecosystem = purl.startsWith('pkg:deb/') ? undefined : purl.slice(4, purl.indexOf('/'));
  return { ecosystem, ...known, ...(out ? { latest_registry: `cluster/${ecosystem}`, latest_published_at: new Date(Date.now() - out * 86_400_000).toISOString() } : {}) };
};
const SAMPLES = [
  ['medium', 'CVE-2026-FAIL-SYNC-9042 express-fileupload: Temporary upstream sync throttle', 'sca', 'trivy', 'pkg:npm/express-fileupload@1.4.0', ['FIX_AVAILABLE', 'PRODUCTION_ENV']],
  ['medium', 'CVE-2026-UNSCORED-9041 express-fileupload: Resource Exhaustion during multipart upload', 'sca', 'trivy', 'pkg:npm/express-fileupload@1.4.0', ['FIX_AVAILABLE', 'PRODUCTION_ENV']],
  ['high', 'CVE-2026-2359 multer: Multer vulnerable to Denial of Service', 'sca', 'trivy', 'pkg:npm/multer@1.4.4', ['EPSS_HIGH', 'FIX_AVAILABLE', 'PRODUCTION_ENV']],
  ['critical', 'AWS access key committed in config/prod.env', 'secrets', 'gitleaks', 'config/prod.env:12', ['SECRET_VERIFIED', 'INTERNET_FACING', 'PRODUCTION_ENV']],
  ['critical', 'CVE-2024-3094 xz-utils backdoor in liblzma', 'sca', 'trivy', 'pkg:deb/debian/xz-utils@5.6.0', ['KEV', 'EPSS_HIGH', 'INTERNET_FACING']],
  ['critical', 'SQL injection in order search handler', 'sast', 'semgrep', 'internal/orders/search.go:88', ['INTERNET_FACING', 'SENSITIVE_DATA']],
  ['critical', 'CVE-2023-44487 HTTP/2 rapid reset', 'sca', 'grype', 'pkg:golang/golang.org/x/net@0.12.0', ['KEV', 'EPSS_HIGH', 'COMPENSATING_CONTROL']],
  ['high', 'Server-side request forgery in webhook fetcher', 'sast', 'semgrep', 'internal/hooks/fetch.go:41', ['INTERNET_FACING', 'PRODUCTION_ENV']],
  ['high', 'CVE-2024-21626 runc container escape', 'container', 'trivy', 'pkg:golang/github.com/opencontainers/runc@1.1.11', ['EPSS_MODERATE', 'PRODUCTION_ENV']],
  ['high', 'Hard-coded JWT signing secret', 'secrets', 'gitleaks', 'src/auth/jwt.ts:9', ['SENSITIVE_DATA']],
  ['high', 'Prototype pollution in lodash.merge', 'sca', 'osv-scanner', 'pkg:npm/lodash@4.17.20', ['FIX_AVAILABLE', 'AGING_DEBT']],
  ['high', 'Container runs as root', 'iac', 'checkov', 'deploy/k8s/payments.yaml:27', ['PRODUCTION_ENV']],
  ['medium', 'Missing Content-Security-Policy header', 'dast', 'zap', 'https://shop.example.com/', ['INTERNET_FACING']],
  ['medium', 'Weak TLS cipher suites enabled', 'dast', 'zap', 'https://api.example.com/', ['INTERNET_FACING', 'COMPENSATING_CONTROL']],
  ['medium', 'Regular expression denial of service in semver', 'sca', 'trivy', 'pkg:npm/semver@7.3.2', ['FIX_AVAILABLE']],
  ['medium', 'Unvalidated redirect after login', 'sast', 'semgrep', 'web/login.py:120', ['INTERNET_FACING']],
  ['medium', 'S3 bucket without access logging', 'iac', 'checkov', 'infra/s3.tf:14', []],
  ['low', 'Verbose error message reveals stack trace', 'sast', 'semgrep', 'internal/api/errors.go:55', ['UNREACHABLE']],
  ['low', 'Cookie without SameSite attribute', 'dast', 'zap', 'https://shop.example.com/cart', []],
  ['low', 'Outdated base image alpine:3.16', 'container', 'trivy', 'pkg:oci/alpine@3.16', ['FIX_AVAILABLE', 'AGING_DEBT']],
  ['low', 'Missing HSTS preload directive', 'dast', 'zap', 'https://shop.example.com/', []],
  ['low', 'Unused dependency with known advisory', 'sca', 'osv-scanner', 'pkg:npm/minimist@1.2.5', ['UNREACHABLE']],
  ['info', 'Server version disclosed in response header', 'dast', 'zap', 'https://api.example.com/', []],
  ['info', 'Dockerfile uses latest tag', 'iac', 'checkov', 'Dockerfile:1', []],
  ['info', 'TODO comment mentions security review', 'sast', 'semgrep', 'src/billing/charge.ts:210', []],
  ['info', 'Debug endpoint reachable internally', 'dast', 'zap', 'http://10.0.4.7/debug', ['UNREACHABLE']],
  ['info', 'Package has no declared licence', 'sca', 'trivy', 'pkg:npm/left-pad@1.3.0', []],
  ['info', 'Commented-out credentials in test fixture', 'secrets', 'gitleaks', 'test/fixtures/db.yml:3', []],
];
const STATES = ['open', 'open', 'not_affected', 'under_investigation', 'open', 'risk_accepted', 'open', 'fixed'];
// The first three of the applications above, so that the lists can name them.
const APPS = ['a0000001-0000-4000-8000-000000000001', 'a0000001-0000-4000-8000-000000000002', 'a0000001-0000-4000-8000-000000000003'];

function makeFindings() {
  const now = Date.now();
  return SAMPLES.map(([band, title, category, family, loc, fs], i) => {
    const factors = fs.map((n) => ({ name: n, points: F[n][0], reason: F[n][1] }));
    let total = BAND_BASE[band] + factors.reduce((s, f) => s + f.points, 0);
    total = Math.max(0, Math.min(1000, total));
    const isFile = !loc.startsWith('pkg:') && !loc.startsWith('http');
    const [path, line] = isFile ? loc.split(':') : [loc];
    return {
      finding: {
        id: `f0000000-0000-4000-8000-${String(i + 1).padStart(12, '0')}`,
        asset_id: `a0000000-0000-4000-8000-${String(i + 1).padStart(12, '0')}`,
        application_id: APPS[i % 3],
        team: loc.startsWith('pkg:deb') ? 'platform' : i % 5 === 4 ? undefined : i % 3 === 0 ? 'platform' : 'payments',
        team_source: i % 5 === 4 && !loc.startsWith('pkg:deb') ? undefined : loc.startsWith('pkg:') ? 'application' : 'codeowners',
        owner: i % 4 === 0 ? 'sara.ahmed@acme.example' : i % 4 === 1 ? 'omar@acme.example' : undefined,
        category,
        rule_scanner_family: family,
        rule_id: `${family}.rule.${100 + i}`,
        title,
        vulnerability_id: title.startsWith('CVE-') ? title.split(' ')[0] : null,
        location: loc.startsWith('pkg:') ? { package: { purl: loc, purl_base: loc.slice(0, loc.lastIndexOf('@')), component_name: loc.slice(loc.lastIndexOf('/') + 1, loc.lastIndexOf('@')), installed_version: loc.slice(loc.lastIndexOf('@') + 1), fixed_version: NEWEST[loc]?.fixed } } : { file_path: path, start_line: line ? Number(line) : undefined },
        severity: band,
        risk_score: total,
        state: STATES[i % STATES.length],
        justification: STATES[i % STATES.length] === 'not_affected' ? 'vulnerable_code_not_in_execute_path' : undefined,
        impact_statement: STATES[i % STATES.length] === 'not_affected' ? 'Component included as test dependency only; dead code in production bundle.' : undefined,
        detection: 'present',
        first_seen: new Date(now - (i * 3 + 1) * 86_400_000).toISOString(),
        last_seen: new Date(now - 3_600_000).toISOString(),
        occurrence_count: 1,
        version: 1,
        reopened_count: i % 7 === 5 ? 2 : 0,
        sla_paused_at: STATES[i % STATES.length] === 'risk_accepted' ? new Date(now - 4 * 86_400_000).toISOString() : undefined,
      },
      risk: { base_severity: band, base_points: BAND_BASE[band], factors, total_score: total, band, has_kev: fs.includes('KEV') },
      sla_due_date: new Date(now + (6 - i) * 86_400_000).toISOString(),
      package: loc.startsWith('pkg:') ? newestOf(loc) : undefined,
    };
  }).sort((a, b) => b.risk.total_score - a.risk.total_score);
}
const ALL = makeFindings();
for (const r of ALL) if (r.finding.vulnerability_id?.startsWith('CVE-')) r.risk.decision = r.risk.has_kev ? { name: '3-days-forensic', title: '3 days and forensic triage', days: 3, reason: 'Exploited, gives total control, and is exposed or can be automated. The asset also needs a forensic triage.' } : { name: 'next-upgrade', title: 'With the next upgrade', no_deadline: true, reason: 'Not exploited, not exposed, and cannot be automated. It is fixed when the asset is next upgraded or rebuilt.' };
// One that a dedup policy set aside, because another tool reports the same issue (D237).
{
  const [first, second] = ALL.filter((r) => r.finding.category === 'sca');
  if (second) Object.assign(second.finding, { state: 'duplicate', cross_tool: 'aside', duplicate_of_id: first.finding.id, state_reason: 'another tool reports the same issue' });
}

// Triage (docs/16 D38): the same rules as internal/domain/triage.go, enough to click through the dialog.
const JUSTIFICATIONS = ['component_not_present', 'vulnerable_code_not_present', 'vulnerable_code_not_in_execute_path', 'vulnerable_code_cannot_be_controlled_by_adversary', 'inline_mitigations_already_exist'];
const EVENTS = new Map(); // finding id -> events, oldest first
const eventsOf = (id) => {
  if (!EVENTS.has(id)) EVENTS.set(id, [{ id: 'e-' + id, at: new Date(Date.now() - 5 * 86_400_000).toISOString(), actor: 'system:parser', type: 'created' }]);
  return EVENTS.get(id);
};
const ACCEPTANCES = [
  { id: 'ra-35', status: 'pending', exception_ref: 'payments/legacy-crypto', justification: 'The legacy module is switched off in January', owner: 'user:omar@acme.example', requester: 'user:omar@acme.example', expires_at: '2027-01-31T00:00:00Z', on_expiry: 'notify_only', created_at: '2026-12-23T09:00:00Z', finding_ids: ['f-1', 'f-2', 'f-3'] },
  { id: 'ra-34', status: 'approved', exception_ref: 'payments/internal-admin', justification: 'The admin tools are reachable only over the VPN, and a rewrite is planned', owner: 'user:sara.ahmed@acme.example', requester: 'user:sara.ahmed@acme.example', approver: 'user:boss@acme.example', expires_at: '2027-03-01T00:00:00Z', on_expiry: 'reactivate', created_at: '2026-12-19T09:00:00Z', decided_at: '2026-12-20T10:00:00Z', finding_ids: Array.from({ length: 14 }, (_, i) => `f-${i + 1}`) },
  { id: 'ra-31', status: 'approved', justification: 'The payments admin API is only reachable over the VPN', owner: 'user:sara.ahmed@acme.example', requester: 'user:sara.ahmed@acme.example', approver: 'user:boss@acme.example', expires_at: new Date(Date.now() + 40 * 86400000).toISOString(), on_expiry: 'reactivate', created_at: new Date(Date.now() - 5 * 86400000).toISOString(), finding_ids: ['f0000000-0000-4000-8000-000000000001', 'f0000000-0000-4000-8000-000000000002'] },
  { id: 'ra-32', status: 'pending', justification: 'Legacy crypto algorithm in staging environment undergoing migration in Q1', owner: 'user:omar@acme.example', requester: 'user:omar@acme.example', expires_at: new Date(Date.now() + 60 * 86400000).toISOString(), on_expiry: 'close', created_at: new Date(Date.now() - 2 * 86400000).toISOString(), finding_ids: ['f0000000-0000-4000-8000-000000000003'] },
  { id: 'ra-33', status: 'expired', justification: 'Temporary waiver for CVE-2023-44487 during maintenance window', owner: 'user:sara.ahmed@acme.example', requester: 'user:sara.ahmed@acme.example', approver: 'user:boss@acme.example', expires_at: new Date(Date.now() - 10 * 86400000).toISOString(), on_expiry: 'reactivate', created_at: new Date(Date.now() - 70 * 86400000).toISOString(), finding_ids: ['f0000000-0000-4000-8000-000000000004'] },
];

const PARSERS = (() => {
  const ago = (h) => new Date(Date.now() - h * 3_600_000).toISOString();
  const p = (id, name, family, runtime, extra = {}) => {
    const isSbom = family === 'sbom';
    const isTenant = extra.origin === 'tenant' || id.startsWith('mapping:');
    const resourceKind = isSbom ? 'ClusterSBOMParser' : isTenant ? 'Parser' : 'ClusterParser';
    const resourceName = id.replace(/^cluster:sbom-/, '').replace(/^cluster:/, '').replace(/^mapping:/, '');
    return {
      id, name, kind: 'parser', version: '1', support_level: isTenant ? 'community' : 'cluster',
      category: isSbom ? 'sca' : 'sast', description: `${name} reads its format into ${isSbom ? 'the inventory' : 'findings'}.`,
      family, runtime, origin: isTenant ? 'tenant' : 'cluster',
      resource_kind: resourceKind, resource_name: resourceName,
      module: runtime === 'wasm' ? resourceName : undefined, status: 'ready', ...extra,
    };
  };
  return [
    p('cluster:bandit', 'bandit Parser', 'report', 'wasm', { category: 'sast', last_run: { id: RUNS[3].id, status: 'completed_with_errors', at: ago(26) }, last_success: ago(26) }),
    p('cluster:checkov', 'checkov Parser', 'report', 'wasm', { category: 'iac' }),
    p('cluster:dependencycheck', 'dependencycheck Parser', 'report', 'wasm', { category: 'sca' }),
    p('cluster:genericjson', 'genericjson Parser', 'report', 'wasm', { category: 'sast' }),
    p('cluster:gitlab', 'gitlab Parser', 'report', 'wasm', { category: 'sast' }),
    p('cluster:gitleaks', 'gitleaks Parser', 'report', 'wasm', { category: 'secrets' }),
    p('cluster:grype', 'grype Parser', 'report', 'wasm', { category: 'sca' }),
    p('cluster:kubebench', 'kubebench Parser', 'report', 'wasm', { category: 'compliance' }),
    p('cluster:nuclei', 'nuclei Parser', 'report', 'wasm', { category: 'dast' }),
    p('cluster:prowler', 'prowler Parser', 'report', 'wasm', { category: 'compliance' }),
    p('cluster:sarif', 'sarif Parser', 'report', 'wasm', { category: 'sast', version: '2.1.0', last_run: { id: RUNS[1].id, status: 'completed', at: ago(1) }, last_success: ago(1) }),
    p('cluster:semgrep', 'semgrep Parser', 'report', 'wasm', { category: 'sast', last_run: { id: RUNS[0].id, status: 'completed', at: ago(1) }, last_success: ago(1) }),
    p('cluster:snyk', 'snyk Parser', 'report', 'wasm', { category: 'sca' }),
    p('cluster:trivy', 'trivy Parser', 'report', 'wasm', { category: 'sca' }),
    p('cluster:trufflehog', 'trufflehog Parser', 'report', 'wasm', { category: 'secrets' }),
    p('cluster:zap', 'zap Parser', 'report', 'wasm', { category: 'dast' }),
    p('mapping:pip-audit', 'pip-audit (Declarative)', 'report', 'mapping', { support_level: 'community', origin: 'tenant', category: 'sca', description: 'Declarative mapping parser for pip-audit.' }),
    // Like Go (internal/query/parsers.go): a parser package that failed to compile is listed as refused, with its error.
    p('mapping:acme-dast', 'acme-dast', 'report', 'mapping', { support_level: 'community', origin: 'tenant', category: 'dast', status: 'refused',
      error: 'records: expression "$.alerts[*]" does not compile: unexpected token "*"' }),
    p('cluster:sbom-cyclonedx', 'cyclonedx SBOM Parser', 'sbom', 'wasm', { version: '1.6', last_run: { id: RUNS[1].id, status: 'completed', at: ago(2) }, last_success: ago(2) }),
    p('cluster:sbom-spdx', 'spdx SBOM Parser', 'sbom', 'wasm', { version: '2.3', status: 'ready' }),
    p('cluster:sbom-syft', 'syft SBOM Parser', 'sbom', 'wasm', { version: '1.0', status: 'ready' }),
    p('cluster:sbom-openvex', 'openvex SBOM Parser', 'sbom', 'wasm', { version: '0.2', status: 'ready' }),
  ];
})();

// What internal/domain/connector_catalogue.go says each type is.
const CONNECTOR_KIND = { jira: 'tracker', github: 'tracker', externalTracker: 'tracker', slack: 'notifier', teams: 'notifier', email: 'notifier', webhook: 'notifier', plugin: 'notifier' };

const CONNECTORS = [
  {
    name: 'jira-cloud-corp',
    webhook_url: '/hooks/tracker/0193c2f0-5a3e-7b1c-9f00-2d7c5c1a8e10',
    type: 'jira',
    direction: 'bidirectional',
    enabled: true,
    status: {
      conditions: [{ type: 'Connected', status: 'True', message: 'Connected to acme.atlassian.net (Jira Cloud)' }],
      last_check_time: new Date().toISOString(),
    },
  },
  {
    name: 'github-issues-prod',
    type: 'github',
    direction: 'bidirectional',
    enabled: true,
    status: {
      conditions: [{ type: 'Connected', status: 'True', message: 'App token authenticated with issues:write permission' }],
      last_check_time: new Date().toISOString(),
    },
  },
  {
    name: 'slack-security-secops',
    spec: { routing: { minSeverity: 'high', events: ['finding_created', 'sla_breached'] } },
    type: 'slack',
    direction: 'outbound',
    enabled: true,
    status: {
      conditions: [{ type: 'Connected', status: 'True', message: 'Bot joined #secops-alerts channel' }],
      last_check_time: new Date().toISOString(),
    },
  },
  {
    name: 'teams-incident-response',
    spec: { routing: { minSeverity: 'critical', applications: ['Payments API', 'Customer portal'] } },
    type: 'teams',
    direction: 'outbound',
    enabled: true,
    status: {
      conditions: [{ type: 'Connected', status: 'True', message: 'Incoming webhook endpoint reachable' }],
      last_check_time: new Date().toISOString(),
    },
  },
  {
    name: 'webhook-siem-forwarder',
    type: 'webhook',
    direction: 'outbound',
    enabled: true,
    status: {
      conditions: [{ type: 'Connected', status: 'True', message: 'HMAC signature verification active (200 OK)' }],
      last_check_time: new Date().toISOString(),
    },
  },
  {
    name: 'email-critical-digest',
    type: 'email',
    direction: 'outbound',
    enabled: true,
    status: {
      conditions: [{ type: 'Connected', status: 'True', message: 'SMTP TLS handshake confirmed on port 587' }],
      last_check_time: new Date().toISOString(),
    },
  },
];

const HELD_CLOSES = [
  {
    id: 'hc-001',
    ingest_run_id: RUNS[0].id,
    scope: { tenant_id: 't-1', scan_source_id: 'src-1', scanner_family: 'trivy', asset_id: 'github.com/acme/checkout', track: 'main' },
    finding_ids: ['f0000000-0000-4000-8000-000000000001', 'f0000000-0000-4000-8000-000000000002'],
    created_at: new Date(Date.now() - 7200000).toISOString(),
  },
  {
    id: 'hc-002',
    ingest_run_id: RUNS[3].id,
    scope: { tenant_id: 't-1', scan_source_id: 'src-2', scanner_family: 'semgrep', asset_id: 'github.com/acme/billing', track: 'main' },
    finding_ids: ['f0000000-0000-4000-8000-000000000003'],
    created_at: new Date(Date.now() - 43200000).toISOString(),
  },
];

const inDays = (n) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);
const GROUPS = [
  { id: 'grp-001', tenant_id: 't-1', name: 'Exploited vulnerabilities first', description: 'Everything in the KEV catalogue, before the audit in January.', owner: 'user:sara@acme.example', member_count: 41,
    progress: { open: 9, in_progress: 6, fixed: 22, dismissed: 3, gone: 1 }, due_on: inDays(12), contact: 'https://chat.acme.example/kev', query: 'kev:true severity:critical,high',
    created_at: new Date(Date.now() - 18 * 86400000).toISOString(), updated_at: new Date(Date.now() - 86400000).toISOString() },
  { id: 'grp-002', tenant_id: 't-1', name: 'Rotate the leaked keys', description: 'Secrets found in the history of checkout and billing.', owner: 'user:omar@acme.example', member_count: 8,
    progress: { open: 2, in_progress: 1, fixed: 5, dismissed: 0 }, due_on: inDays(-3), created_at: new Date(Date.now() - 24 * 86400000).toISOString(), updated_at: new Date(Date.now() - 2 * 86400000).toISOString() },
  { id: 'grp-003', tenant_id: 't-1', name: 'Payment gateway hardening', description: 'Findings to fix together in the next release.', owner: 'user:omar@acme.example', member_count: 3,
    progress: { open: 3, in_progress: 0, fixed: 0, dismissed: 0 }, ticket: { status: 'done', external_ref: 'PAY-231', url: 'https://tracker.example/PAY-231' }, created_at: new Date(Date.now() - 12 * 86400000).toISOString() },
  { id: 'grp-004', tenant_id: 't-1', name: 'Base image upgrade', owner: 'user:sara@acme.example', member_count: 17, progress: { open: 0, in_progress: 0, fixed: 17, dismissed: 0 }, due_on: inDays(-20),
    closed_at: new Date(Date.now() - 22 * 86400000).toISOString(), closed_by: 'user:sara@acme.example', created_at: new Date(Date.now() - 60 * 86400000).toISOString() },
];
const GROUP_APPS = [
  { id: 'ga1', name: 'Checkout', slug: 'checkout', progress: { open: 6, in_progress: 3, fixed: 8, dismissed: 1 } },
  { id: 'ga2', name: 'Billing', slug: 'billing', progress: { open: 3, in_progress: 3, fixed: 5, dismissed: 2 } },
  { id: 'ga3', name: 'Search', slug: 'search', progress: { open: 0, in_progress: 0, fixed: 9, dismissed: 0 } },
];

const VIEWS = [
  { id: 'v-01', tenant_id: 't-1', owner: 'sara.ahmed@acme.example', name: 'Critical Internet Facing', query: 'severity:critical internet_facing:true state:open', is_shared: true },
  { id: 'v-02', tenant_id: 't-1', owner: 'omar@acme.example', name: 'Open Secrets in Git', query: 'category:secrets state:open', is_shared: true },
];

const inv = (id, name, kind, application, counts, components = 0) => ({ id, name, kind, application_id: application && APP_ROWS.find((a) => a.name === application)?.id, application_name: application,
  critical_findings: counts[0], high_findings: counts[1], medium_findings: counts[2], low_findings: counts[3], total_findings: counts.reduce((a, b) => a + b, 0), component_count: components, last_seen_at: new Date().toISOString() });
const INVENTORY = [
  inv('inv-1', 'github.com/acme/checkout', 'repository', 'Checkout', [3, 6, 4, 2], 48),
  inv('inv-2', 'github.com/acme/billing', 'repository', 'Billing', [0, 3, 5, 1], 112),
  inv('inv-3', 'registry.acme.example/checkout', 'image', undefined, [0, 0, 0, 0]),
];
const PROOFS = {
  'ra-31': [
    { id: 'p1', name: 'CISO approval - payments admin.pdf', content_type: 'application/pdf', size_bytes: 184320, uploaded_by: 'user:sara.ahmed@acme.example', uploaded_at: new Date(Date.now() - 5 * 86400000).toISOString() },
    { id: 'p2', name: 'RE- VPN-only access confirmed.eml', content_type: 'text/plain; charset=utf-8', size_bytes: 6120, uploaded_by: 'user:boss@acme.example', uploaded_at: new Date(Date.now() - 4 * 86400000).toISOString() },
  ],
};

function applyTriage(row, body, version) {
  const f = row.finding;
  if (version !== undefined && version !== f.version) return { status: 409, title: 'The finding was changed by someone else. Reload it and decide again.' };
  const touches = body.state || body.note || body.owner !== undefined || body.team !== undefined || body.severity || body.tags || body.addTags || body.removeTags;
  if (!touches) return { status: 400, title: 'nothing to change: give a state, severity, tags, an owner or a note' };
  if (body.severity && !body.severityReason) return { status: 400, title: 'a severity override needs a reason' };
  if (body.owner && !body.owner.endsWith('@acme.example')) return { status: 400, title: 'the owner must be a member of this tenant: ' + body.owner + ' is not' };
  if (body.state === 'risk_accepted') return { status: 400, title: 'a risk is accepted through a risk acceptance, which needs an owner and an expiry' };
  if (body.state === 'not_affected' && !JUSTIFICATIONS.includes(body.justification)) return { status: 400, title: 'not_affected needs one of the OpenVEX justifications: ' + JUSTIFICATIONS.join(', ') };
  if (body.state === 'duplicate' && !body.duplicateOf) return { status: 400, title: 'a duplicate needs the id of the finding it duplicates, and it cannot be itself' };
  const evs = eventsOf(f.id);
  if (body.state && body.state !== f.state) {
    evs.push({ id: 'e' + Math.random().toString(36).slice(2), at: new Date().toISOString(), actor: 'user:sara.ahmed@acme.example', type: 'state_changed', from: f.state, to: body.state, note: body.note });
    f.state = body.state;
    f.state_reason = body.note;
    f.justification = body.state === 'not_affected' ? body.justification : undefined;
    f.impact_statement = body.state === 'not_affected' ? body.impactStatement : undefined;
  } else if (body.note) {
    evs.push({ id: 'e' + Math.random().toString(36).slice(2), at: new Date().toISOString(), actor: 'user:sara.ahmed@acme.example', type: 'note_added', note: body.note });
  }
  const now = () => new Date().toISOString();
  const id = () => 'e' + Math.random().toString(36).slice(2);
  if (body.owner !== undefined && body.owner !== (f.owner ?? '')) {
    evs.push({ id: id(), at: now(), actor: 'user:sara.ahmed@acme.example', type: 'owner_changed', from: f.owner ?? '', to: body.owner });
    f.owner = body.owner || undefined;
  }
  if (body.team !== undefined && body.team !== (f.team ?? '')) {
    evs.push({ id: id(), at: now(), actor: 'user:sara.ahmed@acme.example', type: 'team_changed', from: f.team ?? '', to: body.team });
    f.team = body.team || undefined;
    f.team_source = 'manual';
  }
  if (body.severity && body.severity !== f.severity) {
    evs.push({ id: id(), at: now(), actor: 'user:sara.ahmed@acme.example', type: 'severity_changed', from: f.severity, to: body.severity, note: body.severityReason });
    f.severity = body.severity;
    f.severity_override_reason = body.severityReason;
  }
  let tags = body.tags ?? f.tags ?? [];
  if (body.addTags || body.removeTags) tags = [...new Set([...(f.tags ?? []), ...(body.addTags ?? [])])].filter((t) => !(body.removeTags ?? []).includes(t));
  if (tags.join() !== (f.tags ?? []).join()) {
    evs.push({ id: id(), at: now(), actor: 'user:sara.ahmed@acme.example', type: 'tags_changed' });
    f.tags = [...tags].sort();
  }
  f.version += 1;
  return null;
}

function filter(q) {
  let rows = ALL;
  for (const tok of q.split(/\s+/).filter(Boolean)) {
    const neg = tok.startsWith('-');
    const t = neg ? tok.slice(1) : tok;
    const m = /^([a-z]+):(.+)$/.exec(t);
    let test;
    if (m) {
      const vals = m[2].replaceAll('"', '').split(',');
      const field = m[1];
      test = (r) => {
        if (field === 'risk' || field === 'severity') return vals.includes(r.risk.band);
        if (field === 'state') return vals.includes(r.finding.state);
        if (field === 'owner') return vals.some((v) => (v === 'none' ? !r.finding.owner : r.finding.owner === (v === 'me' ? 'sara.ahmed@acme.example' : v)));
        if (field === 'sla') return r.sla_due_date && Date.parse(r.sla_due_date) < Date.now() && !r.finding.sla_paused_at;
        if (field === 'scanner') return vals.includes(r.finding.rule_scanner_family);
        if (field === 'category') return vals.includes(r.finding.category);
        if (field === 'cve') return r.finding.vulnerability_id && vals.some((v) => r.finding.vulnerability_id.toLowerCase().includes(v.toLowerCase()));
        if (field === 'purl') return r.finding.location?.package && vals.some((v) => r.finding.location.package.purl.toLowerCase().includes(v.toLowerCase()));
        if (field === 'team') return vals.some((v) => (v === 'none' ? !r.finding.team : (r.finding.team ?? '').toLowerCase() === v.toLowerCase()));
        if (field === 'fix') return vals.includes(String(!!r.finding.location?.package?.fixed_version));
        return true;
      };
    } else test = (r) => r.finding.title.toLowerCase().includes(t.toLowerCase());
    rows = rows.filter((r) => (neg ? !test(r) : test(r)));
  }
  return rows;
}

const problem = (res, status, title, detail, extra = {}) => {
  res.writeHead(status, { 'Content-Type': 'application/problem+json' });
  res.end(JSON.stringify({ type: `https://rampart.aspm.dev/problems/${status === 401 ? 'unauthorized' : status >= 500 ? 'internal' : 'validation'}`, title, status, detail, request_id: 'req_mock_' + Math.random().toString(36).slice(2, 10), ...extra }));
};
const json = (res, body, status = 200) => {
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(body));
};

// SBOM history (docs/54 W4, D159): three uploads on main and one on staging, the same for every application. The
// answers have the shapes of internal/store/sbom_history.go: list, diff by purl_base, and one package over time.
const SBOM_HISTORY = (() => {
  const day = 86_400_000;
  const c = (base, version, ...licenses) => ({ purl_base: base, name: base.split('/').pop(), version, licenses });
  const docs = [
    { n: 1, track: 'main', age: 30, comps: [c('pkg:npm/lodash', '4.17.20', 'MIT'), c('pkg:npm/left-pad', '1.0.0', 'WTFPL'), c('pkg:npm/react', '17.0.2', 'MIT')] },
    { n: 2, track: 'main', age: 10, comps: [c('pkg:npm/lodash', '4.17.21', 'MIT'), c('pkg:npm/react', '17.0.2', 'MIT'), c('pkg:npm/express-fileupload', '1.3.1', 'MIT'), c('pkg:npm/axios', '0.21.1', 'MIT')] },
    { n: 3, track: 'main', age: 1, comps: [c('pkg:npm/express-fileupload', '1.4.0', 'MIT'), c('pkg:npm/axios', '0.21.1', 'MIT'), c('pkg:maven/org.apache.logging.log4j/log4j-core', '2.14.1', 'Apache-2.0'), c('pkg:npm/react', '18.2.0', 'MIT'), c('pkg:npm/loose-envify', '1.4.0', 'MIT'), c('pkg:generic/gpl-tool', '1.0.0', 'GPL-3.0')] },
    { n: 4, track: 'staging', age: 5, comps: [c('pkg:npm/lodash', '4.17.21', 'MIT'), c('pkg:npm/react', '17.0.2', 'Apache-2.0')] },
  ];
  return docs.map((d) => ({
    id: `0193d000-0000-7000-8000-00000000000${d.n}`,
    asset_id: 'asset-1',
    asset: 'github.com/acme/payments',
    track: d.track,
    created_at: new Date(Date.now() - d.age * day).toISOString(),
    ingest_run_id: `0193d100-0000-7000-8000-00000000000${d.n}`,
    format: 'cyclonedx',
    spec_version: '1.5',
    component_count: d.comps.length,
    comps: d.comps,
  }));
})();
const sbomSummary = (s) => {
  const rest = { ...s };
  delete rest.comps;
  const newer = SBOM_HISTORY.some((o) => o.track === s.track && o.asset_id === s.asset_id && (o.created_at > s.created_at || (o.created_at === s.created_at && o.id < s.id)));
  return { ...rest, newest: !newer };
};
function sbomDiff(a, b) {
  const side = (s) => {
    const m = new Map();
    for (const c of s.comps) {
      const e = m.get(c.purl_base) ?? { purl_base: c.purl_base, name: c.name, versions: [], licenses: [] };
      if (c.version && !e.versions.includes(c.version)) e.versions.push(c.version);
      for (const l of c.licenses) if (!e.licenses.includes(l)) e.licenses.push(l);
      m.set(c.purl_base, e);
    }
    for (const e of m.values()) { e.versions.sort(); e.licenses.sort(); }
    return m;
  };
  const before = side(a), after = side(b);
  const same = (x, y) => x.length === y.length && x.every((v, i) => v === y[i]);
  const out = { from: sbomSummary(a), to: sbomSummary(b), added: [], removed: [], version_changed: [], license_changed: [], unchanged: 0 };
  for (const [base, e] of after) {
    const o = before.get(base);
    if (!o) { out.added.push(e); continue; }
    const ch = { purl_base: base, name: e.name, from_versions: o.versions, to_versions: e.versions, from_licenses: o.licenses, to_licenses: e.licenses };
    const vc = !same(o.versions, e.versions), lc = !same(o.licenses, e.licenses);
    if (vc) out.version_changed.push(ch);
    if (lc) out.license_changed.push(ch);
    if (!vc && !lc) out.unchanged++;
  }
  for (const [base, e] of before) if (!after.has(base)) out.removed.push(e);
  const by = (x, y) => (x.purl_base < y.purl_base ? -1 : x.purl_base > y.purl_base ? 1 : 0);
  for (const k of ['added', 'removed', 'version_changed', 'license_changed']) out[k].sort(by);
  return out;
}
function componentHistory(base, track) {
  const held = SBOM_HISTORY.filter((s) => !track || s.track === track);
  const versions = new Map();
  for (const s of held) {
    for (const c of s.comps.filter((x) => x.purl_base === base)) {
      const v = versions.get(c.version) ?? { version: c.version, first_seen: s.created_at, last_seen: s.created_at, sboms: 0, tracks: [] };
      if (s.created_at < v.first_seen) v.first_seen = s.created_at;
      if (s.created_at > v.last_seen) v.last_seen = s.created_at;
      v.sboms++;
      if (!v.tracks.includes(s.track)) v.tracks.push(s.track);
      v.tracks.sort();
      versions.set(c.version, v);
    }
  }
  const list = [...versions.values()].sort((x, y) => (x.first_seen < y.first_seen ? -1 : x.first_seen > y.first_seen ? 1 : 0));
  const first = list.length ? list.reduce((m, v) => (v.first_seen < m ? v.first_seen : m), list[0].first_seen) : null;
  const last = list.length ? list.reduce((m, v) => (v.last_seen > m ? v.last_seen : m), list[0].last_seen) : null;
  const newest = held.filter((s) => sbomSummary(s).newest);
  const oldest = held.length ? held.reduce((m, s) => (s.created_at < m ? s.created_at : m), held[0].created_at) : null;
  return {
    purl_base: base,
    name: list.length ? base.split('/').pop() : '',
    first_seen: first,
    last_seen: last,
    present: list.length > 0 && newest.some((s) => s.comps.some((c) => c.purl_base === base)),
    versions: list,
    sboms_held: held.length,
    oldest_held: oldest,
  };
}

// What was asked for on the Jobs page.
const retriedJobs = new Set();
const askedTasks = new Set();

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const p = url.pathname;
  const loggedIn = scenario !== 'loggedout';
  const tenant = TENANTS.find((t) => t.slug === tenantSlug) ?? TENANTS[0];

  if (p === '/__mock/scenario') {
    const set = url.searchParams.get('set');
    if (SCENARIOS.includes(set)) {
      scenario = set;
      tenantSlug = 'acme';
      if (set !== 'loggedout') dataMode = set;
    }
    return json(res, { scenario });
  }
  if (p === '/api/v1/ui-config') {
    return json(res, { product: 'Rampart', version: '0.1.0', features: [], login: { methods: LOGIN_METHODS }, locale: { default: 'en' }, supportUrl: '' });
  }
  if (p === '/auth/session') {
    if (!loggedIn) return problem(res, 401, 'Authentication required', 'No active session.');
    return json(res, {
      user: { id: 'u-1', email: 'sara.ahmed@acme.example', name: 'Sara Ahmed' },
      tenant,
      csrfToken: 'mock-csrf-token',
      expiresAt: new Date(Date.now() + 8 * 3_600_000).toISOString(),
    });
  }
  if (p === '/auth/login') {
    const t = url.searchParams.get('tenant');
    const returnTo = url.searchParams.get('return_to') || '/findings';
    if (t === 'nope') {
      res.writeHead(302, { Location: '/login?error=tenant_not_found' });
      return res.end();
    }
    if (t === 'denied') {
      res.writeHead(302, { Location: '/login?error=no_access&request_id=req_mock_denied' });
      return res.end();
    }
    scenario = dataMode;
    res.writeHead(302, { Location: returnTo });
    return res.end();
  }
  if (p === '/auth/local/login' && req.method === 'POST') {
    if (!String(req.headers['content-type'] ?? '').startsWith('application/json')) return problem(res, 415, 'Send the sign-in as JSON', '');
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      try {
        const { username, password } = JSON.parse(body);
        if (username === 'locked') {
          res.setHeader('Retry-After', '900');
          return problem(res, 429, 'This account is locked after too many wrong passwords', 'Try again in 15 minutes, or reset the password with the CLI.');
        }
        if (username === 'admin' && password === 'correct-horse-9') {
          scenario = dataMode;
          res.writeHead(204);
          return res.end();
        }
        return problem(res, 401, 'Wrong username or password', 'Check them and try again.');
      } catch {
        return problem(res, 400, 'A username and a password are required', '');
      }
    });
    return;
  }
  if (p === '/auth/logout' && req.method === 'POST') {
    if (req.headers['x-csrf-token'] !== 'mock-csrf-token') return problem(res, 403, 'Forbidden', 'Missing or wrong CSRF token.');
    scenario = 'loggedout';
    res.writeHead(204);
    return res.end();
  }
  if (p === '/auth/tenant' && req.method === 'POST') {
    if (req.headers['x-csrf-token'] !== 'mock-csrf-token') return problem(res, 403, 'Forbidden', 'Missing or wrong CSRF token.');
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      try {
        const { tenant: slug } = JSON.parse(body);
        if (!TENANTS.some((t) => t.slug === slug)) return problem(res, 404, 'Tenant not found', `No tenant "${slug}".`);
        tenantSlug = slug;
        res.writeHead(204);
        res.end();
      } catch {
        problem(res, 400, 'Invalid body', 'Expected {"tenant":"<slug>"}.');
      }
    });
    return;
  }
  if (p.startsWith('/api/')) {
    if (!loggedIn) return problem(res, 401, 'Authentication required', 'No active session.');
    if (p === '/api/v1/me') return json(res, { user: { id: 'u-1', email: 'sara.ahmed@acme.example', name: 'Sara Ahmed' }, tenant });
    if (p === '/api/v1/me/tenants') return json(res, TENANTS);
    if (p === '/api/v1/me/permissions') return json(res, { role: 'admin', scopes: ['tenant'], permissions: ROLES.items.at(-1).permissions });
    if (p === '/api/v1/taxonomies') return json(res, { items: [
      { id: 'owasp-top10-2021', name: 'OWASP Top 10', version: '2021', source: 'https://owasp.org/Top10/', kind: 'cwe', controls: 10 },
      { id: 'pci-dss-4.0.1-req6', name: 'PCI DSS, requirement 6 and 8.6.2', version: '4.0.1', source: 'https://www.pcisecuritystandards.org/document_library/', kind: 'category', note: 'PCI DSS does not list weaknesses by CWE, so each requirement is assessed by the kind of scan that evidences it.', controls: 6, origin: 'builtin' },
      { id: 'acme-secure-coding', name: 'ACME secure coding policy', version: '2026.1', source: 'https://wiki.acme.example/secpol', kind: 'custom', controls: 5, origin: 'tenant', scope: 'pci', window_days: 30 },
      { id: 'acme-draft', name: 'ACME Cloud Security Benchmark', version: '1.0-draft', kind: 'custom', controls: 8, origin: 'tenant' },
    ] });
    if (p.startsWith('/api/v1/taxonomies/') && p.endsWith('/history')) {
      const d = (n) => new Date(Date.now() - n * 86400000).toISOString().slice(0, 10);
      return json(res, { days: [d(1), d(2), d(3), d(30), d(90)] });
    }
    if (p.startsWith('/api/v1/taxonomies/') && p.endsWith('/attestations') && req.method === 'POST') {
      res.writeHead(201, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ id: 'at-1', status: 'passed', note: 'ok', attested_by: 'user:sara.ahmed@acme.example', attested_at: new Date().toISOString(), expires_at: new Date(Date.now() + 365 * 86400000).toISOString() }));
    }
    if (p === '/api/v1/taxonomies/acme-secure-coding/status') {
      // Like Go (handleTaxonomyStatus): a framework with a complianceScope answers 404 with the reason for an
      // application that does not list that scope. Only Checkout lists "pci" here.
      const forApp = url.searchParams.get('application');
      if (forApp && forApp !== APP_ROWS[0].id && forApp !== APP_ROWS[0].slug) {
        return problem(res, 404, 'not-found', 'This framework does not apply to that application: it does not list the complianceScope pci');
      }
      const z = { critical: 0, high: 0, medium: 0, low: 0 };
      const ago = (n) => new Date(Date.now() - n * 86400000).toISOString();
      return json(res, { id: 'acme-secure-coding', name: 'ACME secure coding policy', version: '2026.1', source: 'https://wiki.acme.example/secpol', kind: 'custom', origin: 'tenant', scope: 'pci',
        controls: 5, evaluated_at: new Date().toISOString(), window_days: 30, status: [
        { id: 'SC-1', name: 'No critical or high injection flaws', status: 'open', open: 3, bands: { ...z, critical: 1, high: 2 }, accepted: 1, query: 'cwe:77,78,79,89 state:open,under_investigation,affected', query_exact: false, evidence: ['semgrep'], assessed_apps: 3, total_apps: 3,
          reason: '3 open findings break it. 1 finding is risk-accepted: approved exceptions, not counted as open.' },
        { id: 'SC-2', name: 'No hard-coded credentials', status: 'clear', open: 0, bands: z, query: 'category:secret state:open,under_investigation,affected', query_exact: true, evidence: ['gitleaks', 'semgrep'], assessed_apps: 3, total_apps: 3,
          reason: 'Nothing that bears on it is open, and a secret scan ran in all 3 applications in the last 30 days.' },
        { id: 'SC-3', name: 'Dependencies with a known exploited vulnerability are patched', status: 'not_assessed', open: 0, bands: z, query: 'category:sca state:open,under_investigation,affected', query_exact: true, evidence: ['trivy'], assessed_apps: 2, total_apps: 3,
          reason: 'Assessed in 2 of 3 applications. The other one had no dependency (SCA) scan in the last 30 days.' },
        { id: 'SC-4', name: 'A threat model is reviewed for each release', description: 'Attested by the application security lead.', status: 'clear', open: 0, bands: z, manual: true,
          attestation: { id: 'at-0', framework_id: 'acme-secure-coding', control_id: 'SC-4', status: 'passed', note: 'Threat model of release 4.2 reviewed', evidence_url: 'https://wiki.acme.example/tm/4.2', attested_by: 'user:omar@acme.example', attested_at: ago(20), expires_at: ago(-345) },
          reason: 'omar@acme.example attested on ' + new Date(Date.now() - 20 * 86400000).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) + ' that it is met; in force until next year.' },
        { id: 'SC-5', name: 'Penetration test of internet-facing services each year', status: 'not_assessed', open: 0, bands: z, manual: true,
          reason: 'A person attests this control, and nobody has yet.' },
      ] });
    }
    if (p.startsWith('/api/v1/taxonomies/') && p.endsWith('/status')) {
      const b = (c, h, m, l) => ({ critical: c, high: h, medium: m, low: l });
      const reasonOf = (status, open) => status === 'open' ? `${open} open findings break it.` : status === 'clear' ? 'Nothing that bears on it is open, and a SAST or DAST scan ran in all 3 applications in the last 30 days.' : 'No SAST or DAST scan ran in the last 30 days, so nothing can be said.';
      const ctl = (id, name, status, bands, evidence) => { const open = Object.values(bands).reduce((a, n) => a + n, 0); return { id, name, status, open, bands, query: 'cwe:89 state:open', query_exact: true, evidence, reason: reasonOf(status, open) }; };
      return json(res, { id: p.split('/')[4], name: 'OWASP Top 10', version: '2021', source: 'https://owasp.org/Top10/', kind: 'cwe', controls: 10, evaluated_at: new Date().toISOString(), window_days: 30, status: [
        ctl('A01:2021', 'Broken Access Control', 'open', b(0, 2, 3, 0), ['semgrep']),
        ctl('A02:2021', 'Cryptographic Failures', 'clear', b(0, 0, 0, 0), ['semgrep', 'trivy']),
        ctl('A03:2021', 'Injection', 'open', b(2, 1, 4, 1), ['semgrep']),
        ctl('A04:2021', 'Insecure Design', 'clear', b(0, 0, 0, 0), ['semgrep']),
        ctl('A06:2021', 'Vulnerable and Outdated Components', 'open', b(1, 5, 2, 0), ['trivy', 'grype']),
        ctl('A09:2021', 'Security Logging and Monitoring Failures', 'not_assessed', b(0, 0, 0, 0), []),
      ] });
    }
    if (p === '/api/v1/me/access') return json(res, { role: 'admin', permissions: ROLES.items.at(-1).permissions, applications: {}, application_permissions: {}, hierarchies: {}, hierarchy_permissions: {} });
    if (p === '/api/v1/access-bindings' && req.method === 'GET') {
      const w = (n) => new Date(Date.now() - n * 86400000).toISOString();
      return json(res, { items: dataMode === 'empty' ? [] : [
        { id: 'bn1', subject: 'sara@acme.example', role: 'owner', application_id: APP_ROWS[0].id, application_name: APP_ROWS[0].name, managed_by: 'api', created_by: 'user:boss@acme.example', created_at: w(30) },
        { id: 'bn2', subject: 'omar@acme.example', role: 'triager', application_id: APP_ROWS[0].id, application_name: APP_ROWS[0].name, managed_by: 'api', created_by: 'user:sara@acme.example', created_at: w(9) },
        { id: 'bn3', subject: 'omar@acme.example', role: 'maintainer', application_id: APP_ROWS[1].id, application_name: APP_ROWS[1].name, managed_by: 'api', created_by: 'user:boss@acme.example', created_at: w(2) },
        { id: 'bn4', subject: 'payments-devs', subject_kind: 'group', idp: 'okta', role: 'triager', hierarchy_path: 'fintech.payments', managed_by: 'k8s', resource: 'acme/payments-devs', created_by: 'resource:acme/payments-devs', created_at: w(5) },
        { id: 'bn6', subject: 'audit-team', subject_kind: 'group', idp: 'okta', role: 'custom:auditor', tenant_scope: true, managed_by: 'k8s', resource: 'audit-team', created_by: 'resource:audit-team', created_at: w(12) },
        { id: 'bn7', subject: 'lina@acme.example', role: 'custom:reviewer', application_id: APP_ROWS[1].id, application_name: APP_ROWS[1].name, managed_by: 'api', created_by: 'user:boss@acme.example', created_at: w(3), problem: 'there is no CustomRole reviewer in this tenant' },
        { id: 'bn5', subject: 'security', subject_kind: 'group', role: 'admin', tenant_scope: true, managed_by: 'k8s', resource: 'security-team', created_by: 'resource:security-team', created_at: w(40) },
      ] });
    }
    if (p === '/api/v1/access-bindings' && req.method === 'POST') { res.writeHead(201, { 'Content-Type': 'application/json' }); return res.end('{"id":"bn-new"}'); }
    if (p.startsWith('/api/v1/assistants/') && req.method === 'DELETE') { res.writeHead(204); return res.end(); }
    if (/^\/api\/v1\/(sessions|tokens)\//.test(p) && req.method === 'DELETE') { ended.add(p.split('/').pop()); res.writeHead(204); return res.end(); }
    if (p.startsWith('/api/v1/access-bindings/') && req.method === 'DELETE') { res.writeHead(204); return res.end(); }
    if (p === '/api/v1/audit' && req.method === 'GET') {
      const w = (n) => new Date(Date.now() - n * 3600000).toISOString();
      const row = (n, actor, action, rt, rid, status) => ({ id: `au${n}`, at: w(n), actor, action, resource_type: rt, resource_id: rid, detail: { method: action.split(' ')[0], status }, request_id: `req_${n}` });
      return json(res, { items: dataMode === 'empty' ? [] : [
        row(1, 'user:sara@acme.example', 'PATCH /api/v1/findings/{id}', 'findings', 'f-18c2', 200),
        row(2, 'user:omar@acme.example', 'PATCH /api/v1/findings/{id}', 'findings', 'f-77aa', 403),
        row(3, 'user:boss@acme.example', 'POST /api/v1/risk-acceptances/{id}/approve', 'risk-acceptances', 'ra-31', 200),
        row(5, 'user:sara@acme.example', 'POST /api/v1/risk-acceptances', 'risk-acceptances', '', 201),
        row(9, 'ci:github/acme/checkout', 'POST /ingest/v1/uploads', 'uploads', '', 201),
      ], next_cursor: '' });
    }
    if (p === '/api/v1/notifications' && req.method === 'GET') {
      const h = (n) => new Date(Date.now() - n * 3600000).toISOString();
      const items = dataMode === 'empty' ? [] : [
        { id: 'n5', kind: 'acceptance_requested', title: 'omar@acme.example asks to accept the risk of 1 finding in Payments API', body: 'Legacy crypto algorithm in staging environment undergoing migration in Q1. It waits for somebody to approve or reject it.', link: '/workflow?sel=ra-32', created_at: h(1), unread: true },
        { id: 'n4', kind: 'close_held', title: `Closing ${HELD_CLOSES[0].finding_ids.length} findings of Payments API waits for a decision`, body: 'The run no longer reports them. They stay open until somebody confirms that they are gone, or discards the close.', link: `/workflow?tab=held_closes&sel=${HELD_CLOSES[0].id}`, created_at: h(1.5), unread: true },
        { id: 'n1', kind: 'sla_breached', title: '3 findings passed their deadline', link: '/findings?q=sla%3Abreached', created_at: h(2), unread: true },
        { id: 'n2', kind: 'sla_due_soon', title: 'A finding is due within a day', body: 'Hard-coded JWT signing secret', link: '/findings?q=sla%3Adue%3A1d', created_at: h(7), unread: true },
        { id: 'n3', kind: 'acceptance_expiring', title: 'A risk acceptance ends in 14 days', body: 'Behind the VPN. Owner: sara@acme.example. 2 findings will return to the queue.', link: '/workflow?sel=ra-31', created_at: h(60), unread: false },
      ];
      return json(res, { items, unread: items.filter((i) => i.unread).length });
    }
    if (p === '/api/v1/notifications/read' && req.method === 'POST') { res.writeHead(204); return res.end(); }
    if (p === '/api/v1/applications') return json(res, { items: APP_ROWS });
    // D93: one application over time. Deterministic, so screenshots and tests are stable: a critical spike that is
    // worked down, highs that creep up, a steady medium/low backlog, and new against fixed per day.
    if (/^\/api\/v1\/applications\/[^/]+\/trend$/.test(p)) return json(res, history(url.searchParams, 1));
    // D247: the same for the whole tenant. The last day is what OVERVIEW says is open, and 5 are late.
    if (p === '/api/v1/dashboards/charts') {
      return json(res, {
        ...history(url.searchParams, 0),
        mttr: [{ band: 'critical', days: 4.2, fixed: 9 }, { band: 'high', days: 11.6, fixed: 21 }, { band: 'medium', days: 38.4, fixed: 14 }, { band: 'low', days: 62.0, fixed: 4 }],
        late_applications: [{ id: APP_ROWS[0].id, slug: 'checkout', name: 'Checkout', late: 4, open: 15 }, { id: APP_ROWS[1].id, slug: 'billing', name: 'Billing', late: 1, open: 9 }],
        late_teams: [{ name: 'payments', late: 4, open: 15 }, { name: '', late: 1, open: 16 }],
      });
    }
    const am = /^\/api\/v1\/applications\/([^/]+)\/summary$/.exec(p);
    if (am) {
      const a = APP_ROWS.find((x) => x.id === am[1] || x.slug === am[1]);
      if (!a) return problem(res, 404, 'Application not found', 'No such application.');
      return json(res, {
        ...a,
        posture_score: 1000 - openLoss(a),
        posture_loss: { open_findings: openLoss(a), deadlines: 0, not_scanned: 0 },
        context: {
          business_criticality: a.business_criticality,
          internet_facing: a.internet_facing,
          data_classification: ['pci', 'pii', 'secret'],
          compensating_controls: ['waf', 'mtls'],
          lifecycle: 'production',
          type: 'repo',
          repository: `github.com/acme/${a.slug}`,
          branch: 'main',
          environment: 'production',
          managed_by: 'crd',
          attributes: {
            has_vpn: true,
            in_financial_zone: true,
            pci_dss: true,
            tier: 1,
            sla_hours: 48,
          },
        },
        sla: { within: 14, late: 3, breached: a.sla_breached, adherence: 14 / (17 + a.sla_breached) },
        mttr: [{ band: 'critical', days: 3.2, fixed: 3 }, { band: 'high', days: 11.8, fixed: 9 }, { band: 'medium', days: 27.5, fixed: 14 }, { band: 'low', days: 41.0, fixed: 6 }],
        coverage: [
          { asset_id: 'as-1', asset: `github.com/acme/${a.slug}`, scanner: 'semgrep', last_scan: day(0.2) },
          { asset_id: 'as-1', asset: `github.com/acme/${a.slug}`, scanner: 'gitleaks', last_scan: day(0.2) },
          { asset_id: 'as-2', asset: `registry.acme.example/${a.slug}`, scanner: 'trivy', last_scan: day(6) },
        ],
        top_findings: ALL.slice(0, 5).map((r) => ({ id: r.finding.id, title: r.finding.title, band: r.risk.band, risk_score: r.risk.total_score, state: r.finding.state, sla_due_date: r.sla_due_date })),
        // D101: one row per kind of testing; DAST and cloud never ran, IaC is stale, and the images are not certain (D258).
        scan_coverage: [
          { category: 'sast', scanners: ['semgrep'], last_scan: day(0.2), open: { critical: 1, high: 3, medium: 2 } },
          { category: 'sca', scanners: ['trivy'], last_scan: day(6), open: { critical: 2, high: 2, medium: 1, low: 1 } },
          { category: 'secret', scanners: ['gitleaks', 'semgrep', 'cluster:trivy'], last_scan: day(0.2), open: {} },
          { category: 'iac', scanners: ['checkov'], last_scan: day(45), open: { medium: 1, low: 1 } },
          { category: 'container', scanners: ['trivy'], last_scan: day(6), open: {}, unconfirmed: true },
          { category: 'dast', scanners: [], open: {} },
          { category: 'cspm', scanners: [], open: {} },
        ],
      });
    }
    const appSourcesMatch = /^\/api\/v1\/applications\/([^/]+)\/sources$/.exec(p);
    if (appSourcesMatch) {
      const a = APP_ROWS.find((x) => x.id === appSourcesMatch[1] || x.slug === appSourcesMatch[1]);
      if (!a) return problem(res, 404, 'Application not found', 'No such application.');
      // Same shape as Go (internal/query/sources.go): {sources, total}.
      const sources = [
          {
            id: 'src-1',
            tenant_id: 't-test',
            application_id: a.id,
            name: `${a.slug}-ci`,
            type: 'upload',
            categories: ['sast', 'sca', 'secret'],
            auth_type: 'multi',
            scanner_family: 'trivy',
            active: true,
            total_runs: 142,
            last_scan_at: day(0.2),
            created_at: day(30),
            updated_at: day(0.2),
          },
          {
            id: 'src-2',
            tenant_id: 't-test',
            application_id: a.id,
            name: 'nightly-deep-scan',
            type: 'ci',
            categories: ['sast'],
            auth_type: 'token',
            scanner_family: 'semgrep',
            active: true,
            total_runs: 28,
            last_scan_at: day(1),
            created_at: day(30),
            updated_at: day(1),
          },
      ];
      return json(res, { sources, total: sources.length });
    }
    const appChangesMatch = /^\/api\/v1\/applications\/([^/]+)\/changes$/.exec(p);
    if (appChangesMatch) {
      const from = url.searchParams.get('from') || day(30).slice(0, 10);
      const to = url.searchParams.get('to') || day(0).slice(0, 10);
      const mkRow = (id, vuln, title, sev, band, score, state, res = undefined) => ({
        id,
        vulnerability_id: vuln,
        rule_id: vuln,
        title,
        category: 'sca',
        severity: sev,
        risk_band: band,
        risk_score: score,
        state,
        resolution: res,
        asset: 'github.com/acme/checkout',
        first_seen: day(15),
        resolved_at: res ? day(2) : null,
        at: day(2)
      });
      return json(res, {
        application: appChangesMatch[1],
        from,
        to,
        days: 30,
        summary: {
          new: 4,
          closed: 3,
          reopened: 1,
          open_at_start: 13,
          open_at_end: 15,
          previous: { from: day(60).slice(0, 10), to: day(31).slice(0, 10), new: 5, closed: 4 }
        },
        daily: [
          { day: day(20).slice(0, 10), new: 2, closed: 0 },
          { day: day(12).slice(0, 10), new: 1, closed: 1 },
          { day: day(5).slice(0, 10), new: 1, closed: 1 },
          { day: day(2).slice(0, 10), new: 0, closed: 1 }
        ],
        new: [
          mkRow('f0000000-0000-4000-8000-000000000007', 'CVE-2023-44487', 'HTTP/2 Rapid Reset Denial of Service', 'critical', 'critical', 970, 'open'),
          mkRow('f0000000-0000-4000-8000-000000000004', 'AWS-KEY-001', 'AWS access key committed in config/prod.env', 'critical', 'critical', 1000, 'open'),
          mkRow('f0000000-0000-4000-8000-000000000003', 'CVE-2026-2359', 'Multer vulnerable to Denial of Service', 'high', 'high', 720, 'open'),
          mkRow('f0000000-0000-4000-8000-000000000008', 'SSRF-002', 'Server-side request forgery in webhook fetcher', 'high', 'high', 650, 'open')
        ],
        closed: [
          mkRow('f-closed-1', 'CVE-2024-21626', 'runc container escape patched in v1.1.12', 'critical', 'critical', 880, 'fixed', 'fixed'),
          mkRow('f-closed-2', 'CVE-2023-38545', 'curl SOCKS5 heap buffer overflow', 'high', 'high', 710, 'fixed', 'fixed'),
          mkRow('f-closed-3', 'SEMGREP-102', 'Cross-site scripting via unescaped template', 'medium', 'medium', 450, 'fixed', 'fixed')
        ],
        reopened: [
          mkRow('f-reopen-1', 'CVE-2022-42889', 'Apache Commons Text Text4Shell RCE', 'high', 'high', 750, 'open')
        ],
        open: [
          mkRow('f0000000-0000-4000-8000-000000000007', 'CVE-2023-44487', 'HTTP/2 Rapid Reset Denial of Service', 'critical', 'critical', 970, 'open'),
          mkRow('f0000000-0000-4000-8000-000000000004', 'AWS-KEY-001', 'AWS access key committed in config/prod.env', 'critical', 'critical', 1000, 'open')
        ],
        truncated: []
      });
    }
    const appComplianceMatch = /^\/api\/v1\/applications\/([^/]+)\/compliance$/.exec(p);
    if (appComplianceMatch) {
      // Like Go: a framework with a complianceScope (acme-secure-coding, scope pci) reads only the applications
      // that list that scope; here only Checkout does. The others name it under not_in_scope.
      const inPci = appComplianceMatch[1] === APP_ROWS[0].id || appComplianceMatch[1] === APP_ROWS[0].slug;
      const body = {
        application: appComplianceMatch[1],
        evaluated_at: new Date().toISOString(),
        frameworks: [
          {
            id: 'pci-dss-4.0.1-req6',
            name: 'PCI DSS 4.0.1 (Payment Security)',
            version: '4.0.1',
            origin: 'builtin',
            verdict: 'meets',
            controls: 6,
            clear: 6,
            open: 0,
            at_risk: 0,
            not_assessed: 0,
            open_findings: 0,
            overdue_findings: 0,
            accepted_findings: 1,
            window_days: 30
          },
          {
            id: 'acme-secure-coding',
            name: 'Enterprise Secure Coding Policy',
            version: '2026.1',
            origin: 'tenant',
            verdict: 'at_risk',
            controls: 5,
            clear: 3,
            open: 1,
            at_risk: 1,
            not_assessed: 0,
            open_findings: 2,
            overdue_findings: 0,
            earliest_due: new Date(Date.now() + 7 * 86400000).toISOString(),
            accepted_findings: 1,
            window_days: 30
          },
          {
            id: 'owasp-top10-2021',
            name: 'OWASP Top 10 (2021)',
            version: '2021',
            origin: 'builtin',
            verdict: 'gaps',
            controls: 10,
            clear: 4,
            open: 5,
            at_risk: 1,
            not_assessed: 0,
            open_findings: 15,
            overdue_findings: 4,
            earliest_due: new Date(Date.now() + 2 * 86400000).toISOString(),
            accepted_findings: 2,
            window_days: 30
          }
        ],
        not_in_scope: []
      };
      if (!inPci) {
        body.frameworks = body.frameworks.filter((f) => f.id !== 'acme-secure-coding');
        body.not_in_scope = ['ACME secure coding policy'];
      }
      return json(res, body);
    }
    const appCompListMatch = /^\/api\/v1\/applications\/([^/]+)\/components$/.exec(p);
    if (appCompListMatch) {
      return json(res, {
        components: [
          {
            name: 'express-fileupload',
            version: '1.4.0',
            purl: 'pkg:npm/express-fileupload@1.4.0',
            ecosystem: 'npm',
            license: 'MIT',
            type: 'npm',
            direct: true,
            depth: 1,
            vulnerabilities: 2,
            latest_version: '1.5.2', outdated: 'minor', latest_registry: 'cluster/npmjs', latest_published_at: new Date(Date.now() - 160 * 86_400_000).toISOString(), published_at: new Date(Date.now() - 1300 * 86_400_000).toISOString(),
            application_name: 'Checkout'
          },
          {
            name: 'axios',
            version: '0.21.1',
            purl: 'pkg:npm/axios@0.21.1',
            ecosystem: 'npm',
            license: 'MIT',
            type: 'npm',
            direct: true,
            depth: 1,
            vulnerabilities: 1,
            latest_version: '1.13.2', outdated: 'major', latest_registry: 'cluster/npmjs', latest_published_at: new Date(Date.now() - 40 * 86_400_000).toISOString(), published_at: new Date(Date.now() - 2100 * 86_400_000).toISOString(),
            application_name: 'Checkout'
          },
          {
            name: 'log4j-core',
            version: '2.14.1',
            purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
            ecosystem: 'maven',
            license: 'Apache-2.0',
            type: 'maven',
            direct: true,
            depth: 1,
            vulnerabilities: 2,
            latest_version: '2.25.3', outdated: 'minor', latest_registry: 'cluster/maven-central', latest_published_at: new Date(Date.now() - 12 * 86_400_000).toISOString(), published_at: new Date(Date.now() - 2090 * 86_400_000).toISOString(),
            application_name: 'Checkout'
          },
          {
            name: 'react',
            version: '18.2.0',
            purl: 'pkg:npm/react@18.2.0',
            ecosystem: 'npm',
            license: 'MIT',
            type: 'npm',
            direct: true,
            depth: 1,
            vulnerabilities: 0,
            latest_version: '18.2.0', outdated: 'current', latest_registry: 'cluster/npmjs', published_at: new Date(Date.now() - 1280 * 86_400_000).toISOString(),
            application_name: 'Checkout'
          },
          {
            name: 'loose-envify',
            version: '1.4.0',
            purl: 'pkg:npm/loose-envify@1.4.0',
            ecosystem: 'npm',
            license: 'MIT',
            type: 'npm',
            direct: false,
            depth: 2,
            vulnerabilities: 0,
            application_name: 'Checkout'
          },
          {
            name: 'gpl-tool',
            version: '1.0.0',
            purl: 'pkg:generic/gpl-tool@1.0.0',
            ecosystem: 'generic',
            license: 'GPL-3.0',
            type: 'generic',
            direct: false,
            depth: 2,
            vulnerabilities: 0,
            not_compared: { reason: 'unsupported' },
            application_name: 'Checkout'
          },
          ...[['bash', '5.2.15-2'], ['libssl3', '3.0.17-1'], ['zlib1g', '1.2.13']].map(([name, version]) => ({
            name, version, purl: `pkg:deb/debian/${name}@${version}?arch=amd64&distro=debian-12`, type: 'deb', license: 'GPL-3.0-or-later', direct: false, vulnerabilities: 0,
            not_compared: { reason: 'no_data', ecosystem: 'Debian' }, application_name: 'Checkout',
          })),
        ],
        total: 9,
        truncated: false
      });
    }
    const appGraphMatch = /^\/api\/v1\/applications\/([^/]+)\/sbom\/graph$/.exec(p);
    if (appGraphMatch) {
      const zRisk = { critical: 0, high: 0, medium: 0, low: 0 };
      return json(res, {
        asset_id: appGraphMatch[1],
        format: 'CycloneDX',
        spec_version: '1.5',
        root: 'app',
        has_dependencies: true,
        total_components: 5,
        direct_components: 3,
        transitive_components: 2,
        unreachable_components: 0,
        nodes: [
          { id: 'app', name: 'Checkout Payment Gateway', version: '2.14.0', root: true, depth: 0, vulnerabilities: zRisk },
          { id: 'pkg:npm/express-fileupload@1.4.0', name: 'express-fileupload', version: '1.4.0', purl: 'pkg:npm/express-fileupload@1.4.0', direct: true, depth: 1, licenses: ['MIT'], vulnerabilities: { ...zRisk, high: 1, medium: 1 } },
          { id: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', name: 'log4j-core', version: '2.14.1', purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', direct: true, depth: 1, licenses: ['Apache-2.0'], vulnerabilities: { ...zRisk, critical: 1, high: 1 } },
          { id: 'pkg:npm/react@18.2.0', name: 'react', version: '18.2.0', purl: 'pkg:npm/react@18.2.0', direct: true, depth: 1, licenses: ['MIT'], vulnerabilities: zRisk },
          { id: 'pkg:npm/loose-envify@1.4.0', name: 'loose-envify', version: '1.4.0', purl: 'pkg:npm/loose-envify@1.4.0', direct: false, depth: 2, licenses: ['MIT'], vulnerabilities: { ...zRisk, low: 1 } },
        ],
        edges: [
          { from: 'app', to: 'pkg:npm/express-fileupload@1.4.0' },
          { from: 'app', to: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1' },
          { from: 'app', to: 'pkg:npm/react@18.2.0' },
          { from: 'pkg:npm/react@18.2.0', to: 'pkg:npm/loose-envify@1.4.0' },
        ]
      });
    }
    if (p === '/api/v1/dashboards/overview') return json(res, OVERVIEW());
    if (p === '/api/v1/uploads/direct' && req.method === 'POST') {
      return json(res, { ingestRunId: '00000001-aaaa-bbbb-cccc-000000000001', status: 'completed' }, 201);
    }
    if ((p === '/api/v1/openapi.json' || p === '/openapi.json') && req.method === 'GET') {
      return json(res, { openapi: '3.0.3', info: { title: 'Rampart API', version: '1.0.0' } });
    }
    if (p === '/api/v1/runs') {
      if (scenario === 'error') return problem(res, 500, 'Failed to list runs', 'The database did not answer within 5 s.');
      return json(res, { items: dataMode === 'empty' ? null : RUNS, next_cursor: '' });
    }
    if (p.startsWith('/api/v1/runs/')) {
      const r = RUNS.find((x) => x.id === p.split('/').pop());
      return r ? json(res, r) : problem(res, 404, 'Run not found', 'No such run.');
    }
    if (p === '/api/v1/risk-acceptances' && req.method === 'GET') return json(res, { items: ACCEPTANCES });
    const ram = /^\/api\/v1\/risk-acceptances\/([^/]+)(\/proofs)?$/.exec(p);
    if (ram) {
      const ra = ACCEPTANCES.find((x) => x.id === ram[1]);
      if (!ra) return problem(res, 404, 'Risk acceptance not found');
      if (!ram[2]) return json(res, ra);
      if (req.method === 'POST') {
        // The real server checks the file's bytes; the mock only reads the name it was given.
        let size = 0;
        req.on('data', (c) => (size += c.length));
        req.on('end', () => {
          const p2 = { id: 'p' + Math.random().toString(36).slice(2), name: 'attached.pdf', content_type: 'application/pdf', size_bytes: size, uploaded_by: 'user:sara.ahmed@acme.example', uploaded_at: new Date().toISOString() };
          (PROOFS[ra.id] ??= []).push(p2);
          json(res, p2, 201);
        });
        return;
      }
      return json(res, { items: PROOFS[ra.id] ?? [] });
    }
    if (p === '/api/v1/vex' && req.method === 'POST') { // OpenVEX only; the real server reads CycloneDX VEX too
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        let doc;
        try { doc = JSON.parse(body); } catch { return problem(res, 400, 'Validation failed', 'the document is not valid JSON'); }
        if (!String(doc['@context']).includes('openvex')) return problem(res, 400, 'Validation failed', 'the document is not OpenVEX or CycloneDX VEX');
        const dry = url.searchParams.get('dryRun') === 'true';
        const out = { format: 'openvex', dry_run: dry, statements: doc.statements.length, matched: 0, applied: 0, unchanged: 0, stale: 0, rejected: [], unmatched: [], failed: [], changes: [] };
        for (const s of doc.statements) {
          const purls = (s.products ?? []).map((x) => x['@id']);
          const st = { vulnerability: s.vulnerability?.name ?? '', packages: purls };
          if (!purls.length) { out.rejected.push({ ...st, reason: 'the statement names no package, and a decision for a whole product is not applied' }); continue; }
          const about = ALL.filter(({ finding: f }) => f.application_id === url.searchParams.get('application') && f.vulnerability_id === st.vulnerability && purls.some((x) => x === f.location.package?.purl || x === f.location.package?.purl_base));
          if (!about.length) out.unmatched.push({ ...st, reason: 'no finding matches this vulnerability and package' });
          for (const row of about) {
            const f = row.finding, pk = { vulnerability: st.vulnerability, package: f.location.package.component_name, version: f.location.package.installed_version };
            out.matched++;
            if (f.state === s.status) { out.unchanged++; continue; }
            const from = f.state;
            if (from === 'not_affected' && s.status === 'fixed') { out.failed.push({ id: f.id, ...pk, error: 'cannot transition from not_affected to fixed' }); continue; }
            if (!dry) applyTriage(row, { state: s.status, justification: s.justification, note: `VEX (openvex) from ${doc.author}` });
            out.applied++;
            out.changes.push({ finding_id: f.id, ...pk, from, to: s.status, justification: s.justification });
          }
        }
        json(res, out);
      });
      return;
    }
    if (p === '/api/v1/findings/bulk' && req.method === 'POST') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const b = JSON.parse(body || '{}');
        const rows = b.ids ? ALL.filter((r) => b.ids.includes(r.finding.id)) : filter(b.q ?? '');
        const out = { matched: rows.length, updated: 0, unchanged: 0, failed: [] };
        for (const r of rows) {
          const err = applyTriage(r, b.patch ?? {}, undefined);
          if (err) out.failed.push({ id: r.finding.id, error: err.title });
          else out.updated++;
        }
        json(res, out);
      });
      return;
    }
    const fm = /^\/api\/v1\/findings\/([^/]+)(\/events)?$/.exec(p);
    if (fm) {
      const row = ALL.find((r) => r.finding.id === fm[1]);
      if (!row) return problem(res, 404, 'Finding not found');
      if (fm[2] && req.method === 'GET') return json(res, { items: eventsOf(row.finding.id) });
      if (!fm[2] && req.method === 'GET') {
        const sca = row.finding.category === 'sca';
        const d = (n) => new Date(Date.now() - n * 86400000).toISOString();
        const reported_by = [{ scanner: sca ? 'trivy' : row.finding.rule_scanner_family, name: sca ? 'trivy' : row.finding.rule_scanner_family, version: '0.58.1', first_seen: d(12), last_seen: d(1), reports: 9, present: true, tool_severity: row.finding.severity, latest_run_id: 'r1', locations: 1 }];
        const also_reported_by = sca ? [{ id: ALL.find((r) => r.finding.id !== row.finding.id)?.finding.id ?? row.finding.id, scanner: 'grype', rule_id: row.finding.rule_id, state: 'open' }] : [];
        const family = row.finding.rule_scanner_family || 'gitleaks';
        const fid = row.finding.id;
        const occurrences = [
          {
            id: `occ-${fid}-1`,
            location: row.finding.location,
            scanner_name: family,
            scanner_version: '8.18.2',
            tool_severity: row.finding.tool_severity || row.finding.severity || 'high',
            tool_record_id: `rule-${family}:rec-4f918e`,
            first_seen: d(7),
            last_seen: d(1),
            normalized: family === 'gitleaks' || row.finding.category === 'secret' ? {
              commit: '4f918e38a2b5c719e8a931405b63201460e1d892',
              author: 'Sara Ahmed',
              email: 'sara.ahmed@acme.example',
              date: '2026-11-18T14:22:10Z',
              entropy: 4.821,
              fingerprint: 'gl-secret-fingerprint-a8f192b0',
              message: 'feat: add internal payment signing client configuration',
              rule_id: row.finding.rule_id || 'generic-api-key',
              tags: ['key', 'secret', 'confidential']
            } : {
              package_name: 'express-fileupload',
              installed_version: '1.4.0',
              fixed_version: '1.4.1',
              purl: row.finding.location?.package?.purl || 'pkg:npm/express-fileupload@1.4.0',
              primary_url: 'https://nvd.nist.gov/vuln/detail/CVE-2023-44487',
              ecosystem: 'npm'
            },
            raw: {
              RuleID: row.finding.rule_id || 'generic-api-key',
              Description: row.finding.title,
              Commit: '4f918e38a2b5c719e8a931405b63201460e1d892',
              Author: 'Sara Ahmed',
              Email: 'sara.ahmed@acme.example',
              Date: '2026-11-18T14:22:10Z',
              Secret: '[redacted]',
              Entropy: 4.821
            }
          },
          {
            id: `occ-${fid}-2`,
            scanner_name: 'trivy',
            scanner_version: '0.58.0',
            tool_severity: 'critical',
            tool_record_id: 'trivy:vuln:CVE-2023-44487',
            first_seen: d(5),
            last_seen: d(1),
            normalized: {
              target: 'package-lock.json',
              class: 'lang-pkgs',
              type: 'npm',
              installed_version: '1.4.0',
              fixed_version: '1.4.1',
              primary_url: 'https://avd.aquasec.com/nvd/cve-2023-44487',
              cwe_ids: ['CWE-400', 'CWE-770']
            },
            raw: {
              VulnerabilityID: 'CVE-2023-44487',
              PkgName: 'express-fileupload',
              InstalledVersion: '1.4.0',
              FixedVersion: '1.4.1',
              Severity: 'CRITICAL',
              PrimaryURL: 'https://avd.aquasec.com/nvd/cve-2023-44487'
            }
          }
        ];
        const controls = [
          { framework_id: 'soc2', framework: 'SOC 2 Type II', version: '2022', control_id: 'CC6.1', control: 'Logical Access and Boundary Protection', due: d(-15), overdue: false },
          { framework_id: 'cis-k8s', framework: 'CIS Kubernetes', version: '1.8.0', control_id: '5.1.3', control: 'Minimize wildcard RBAC permissions', due: d(2), overdue: true }
        ];
        return json(res, { ...row, reported_by, also_reported_by, occurrences, controls });
      }
      if (!fm[2] && req.method === 'PATCH') {
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => {
          const ifMatch = req.headers['if-match'];
          const err = applyTriage(row, JSON.parse(body || '{}'), ifMatch ? Number(String(ifMatch).replace(/"/g, '')) : undefined);
          if (err) return problem(res, err.status, err.title, undefined);
          json(res, row);
        });
        return;
      }
    }
    // Licence groups (D158): none installed, as on a fresh install (defaults live in the rampart-policies chart).
    if (p === '/api/v1/license-groups' && req.method === 'GET') return json(res, { items: [], total: 0, spdx_list_version: '3.29.0' });
    // Ticketing containers & queue (docs/49): external gRPC trackers, probe events, opened tickets + outbox.
    // Who assigns the findings of an application (D264).
    const who = /^\/api\/v1\/applications\/([^/]+)\/ownership$/.exec(p);
    if (who) {
      globalThis.__ownership ??= {};
      const o = (globalThis.__ownership[who[1]] ??= { from_codeowners: true, assigned_team: '' });
      if (req.method !== 'PATCH') return json(res, o);
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        Object.assign(o, JSON.parse(body || '{}'), { updated_by: 'user:sara.ahmed@acme.example', updated_at: new Date().toISOString() });
        json(res, { ...o, applied: { findings: 12, changed: 7 } });
      });
      return;
    }
    if (p === '/api/v1/teams') {
      const open = {};
      for (const { finding: f } of ALL) if (f.team) open[f.team] = (open[f.team] ?? 0) + (['open', 'under_investigation', 'affected'].includes(f.state) ? 1 : 0);
      return json(res, { teams: dataMode === 'empty' ? [] : Object.entries(open).map(([name, n]) => ({ name, open: n })).sort((a, b) => b.open - a.open) });
    }
    if (p.startsWith('/api/v1/trackers')) {
      const ago = (m) => new Date(Date.now() - m * 60_000).toISOString();
      const key = (x) => [x.scope, x.namespace ?? '', x.name].join('/');
      globalThis.__trackers ??= {
        items: [
          { scope: 'cluster', name: 'jira-tracker', enabled: true, state: 'ready', protocol: 'grpc', target: 'jira-tracker.rampart-system.svc.cluster.local:50051', tls: 'off', timeout_seconds: 30, bound_connectors: 1, updated_at: ago(1800) },
          { scope: 'tenant', namespace: 'acme', name: 'linear-tracker', enabled: true, state: 'refused', reason: 'a namespaced ExternalTracker may name a service, not an endpoint', protocol: 'grpc', tls: 'off', timeout_seconds: 30, bound_connectors: 0, updated_at: ago(45) },
        ],
        events: {},
      };
      const st = globalThis.__trackers;
      const withLast = (x) => ({ ...x, last_event: st.events[key(x)]?.[0] });
      if (p === '/api/v1/trackers' && req.method === 'GET') return json(res, { items: st.items.map(withLast), total: st.items.length });
      if (p === '/api/v1/trackers/events' && req.method === 'GET') {
        const ref = { scope: url.searchParams.get('scope'), namespace: url.searchParams.get('namespace') ?? '', name: url.searchParams.get('name') };
        return json(res, { events: st.events[key(ref)] ?? [], total: (st.events[key(ref)] ?? []).length });
      }
      if (p === '/api/v1/trackers/test' && req.method === 'POST') {
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => {
          const ref = JSON.parse(body || '{}');
          const found = st.items.find((i) => key(i) === key(ref));
          if (!found) return problem(res, 404, 'No such external tracker', undefined);
          const ok = found.state !== 'refused';
          const ev = {
            id: 'tev-' + Math.random().toString(36).slice(2, 8),
            event: 'test',
            outcome: ok ? 'succeeded' : 'failed',
            message: ok ? 'Serving: Reference Jira Container 1.0.0 (create_issue, find_by_label, comment, close, two_way_webhook)' : `The tracker spec was refused: ${found.reason}`,
            latency_ms: ok ? 7 : 1,
            actor: 'user:admin',
            at: new Date().toISOString(),
            detail: { target: found.target ?? '', capabilities: 'create_issue,find_by_label,comment,close,two_way_webhook' },
          };
          (st.events[key(found)] ??= []).unshift(ev);
          json(res, {
            ok,
            outcome: ev.outcome,
            message: ev.message,
            latency_ms: ev.latency_ms,
            provider: 'jira',
            display_name: 'Reference Jira Container',
            version: '1.0.0',
            capabilities: ['create_issue', 'find_by_label', 'comment', 'close', 'two_way_webhook'],
            declared_secrets: [{ name: 'token', holds: 'Jira email:apiToken', required: true }],
            event: ev,
          });
        });
        return;
      }
    }
    if (/^\/api\/v1\/findings\/[^/]+\/tickets$/.test(p)) {
      const at = new Date(Date.now() - 26 * 3600e3).toISOString();
      const id = p.split('/')[4];
      const its = (ref) => json(res, { connection: 'payments-tickets', can_link: true, tickets: [{ id: `t-${ref}`, connector: 'payments-tickets', external_ref: ref, url: `https://jira.example.com/browse/${ref}`, state: 'open', finding_count: 1, created_at: at, updated_at: at, seen: 'doing', seen_status: 'In Review', can_assign: true, assignee: ticketHas.get(`t-${ref}`) ?? 'Robin Park', seen_at: at }] });
      if (ticketsLinked.get(id)) return its(ticketsLinked.get(id));
      if (ticketsLinked.has(id)) return json(res, { tickets: [], connection: 'payments-tickets', can_link: true });
      if (id.charCodeAt(id.length - 1) % 2) return json(res, { tickets: [], connection: 'payments-tickets', can_link: true, before: !ticketsAsked.has(id), waiting: ticketsAsked.has(id) ? { finding_id: id, status: 'reserved', attempts: 0, next_attempt_at: at, updated_at: at } : undefined });
      return its('SEC-112');
    }
    if (/^\/api\/v1\/tickets\/(link|[^/]+\/(unlink|comment|assign))$/.test(p) && req.method === 'POST') { // D292
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const b = JSON.parse(body || '{}');
        if (p.endsWith('/unlink')) ticketsLinked.set(b.finding, '');
        if (p.endsWith('/unlink') || p.endsWith('/comment')) { res.writeHead(204); res.end(); return; }
        if (p.endsWith('/assign')) {
          if (b.email && !b.email.endsWith('@example.com')) return json(res, { type: 'about:blank', title: 'Nobody with this address is a member here', status: 422 }, 422);
          const name = b.email ? 'Sam Doe' : '';
          ticketHas.set(p.split('/')[4], name);
          return json(res, { assigned: true, name });
        }
        const ref = String(b.ticket).split('/').pop();
        if (!/^SEC-\d+$/.test(ref)) return json(res, { type: 'about:blank', title: `${ref} is not in a project of this connection.`, status: 404 }, 404);
        const ids = b.ids ?? filter(b.q ?? '').map((r) => r.finding.id);
        ids.forEach((id) => ticketsLinked.set(id, ref));
        json(res, { matched: ids.length, linked: ids.length, has_ticket: 0, not_open: 0, failed: [], title: 'Rotate the keys of the payment service', ticket: { id: `t-${ref}`, connector: 'payments-tickets', external_ref: ref, url: `https://jira.example.com/browse/${ref}`, state: 'open', finding_count: ids.length, created_at: new Date().toISOString(), updated_at: new Date().toISOString() } });
      });
      return;
    }
    if (p === '/api/v1/tickets' && req.method === 'POST') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const b = JSON.parse(body || '{}');
        const ids = b.ids ?? filter(b.q ?? '').map((r) => r.finding.id);
        ids.forEach((id) => ticketsAsked.add(id));
        json(res, { matched: ids.length, asked: ids.length, has_ticket: 0, not_open: 0, failed: [] }, 202);
      });
      return;
    }
    if (p === '/api/v1/tickets' && req.method === 'GET') {
      return json(res, {
        configured: true,
        tickets: [
          ['SEC-112', { seen: 'doing', seen_status: 'In Review', assignee: 'Robin Park' }],
          ['SEC-110', { seen: 'todo', seen_status: 'To Do' }],
          ['SEC-109', { seen: 'done', seen_status: 'Done', seen_reason: 'fixed', seen_by: 'Robin Park', answer: 'waiting' }],
          ['SEC-107', { seen: 'done', seen_status: "Won't Do", seen_reason: 'wont_do', seen_by: 'Sam Ortiz', answer: 'requested' }],
          ['SEC-106', { seen: 'done', seen_status: 'Closed', seen_reason: 'false_positive', seen_by: 'Sam Ortiz', answer: 'asked', answer_note: 'Review the finding and decide.' }],
          ['SEC-104', { state: 'closed', wanted: 'open', answer: 'back', answer_note: 'A scan that was made after this ticket was closed still reports the finding.' }],
          ['SEC-98', { wanted: 'closed', given_up: true, error: 'no Jira transition leads from here to "Done"', finding_count: 2, seen: 'doing', seen_status: 'In Progress', assignee: 'Lee Novak' }],
          ['SEC-91', { state: 'closed', seen: 'done', seen_status: 'Done', seen_reason: 'fixed', seen_by: 'Rampart' }],
        ].map(([ref, more], n) => {
          const at = new Date(Date.now() - n * 47 * 60000).toISOString();
          return { id: `t-${ref}`, connector: 'payments-tickets', external_ref: ref, url: `https://jira.example.com/browse/${ref}`, state: 'open', finding_count: 1, created_at: at, updated_at: at, seen_at: more.seen && at, ...more };
        }),
        outbox: [],
      });
    }
    // Analyzers (internal/query/analyzers.go): a service, the built-in matcher, one refused resource; Test and Analyze add events.
    if (p.startsWith('/api/v1/analyzers')) {
      const ago = (m) => new Date(Date.now() - m * 60_000).toISOString();
      const key = (a) => [a.kind, a.scope, a.namespace ?? '', a.name].join('/');
      globalThis.__analyzers ??= {
        items: [
          { kind: 'external', scope: 'cluster', name: 'sonatype-oss-index', enabled: true, ready: true, protocol: 'grpc', target: 'sonatype-analyzer.rampart-system.svc.cluster.local:9090', timeout_seconds: 60, secure: false, updated_at: ago(3000) },
          { kind: 'sbom', scope: 'cluster', name: 'native-matcher', enabled: true, ready: true, engine: 'hybrid', min_confidence: 0.8, match_direct_only: false, sources: { osv: true, ghsa: true, nvd: false }, schedule: '0 3 * * *', updated_at: ago(3000) },
          { kind: 'external', scope: 'tenant', namespace: 'acme', name: 'internal-scanner', enabled: true, ready: false, error: 'spec.protocol: "http" is not supported: the server has no HTTP client', updated_at: ago(90) },
        ],
        events: {},
      };
      const st = globalThis.__analyzers;
      const withLast = (a) => ({ ...a, last_event: st.events[key(a)]?.[0] });
      const ev = (a, event, outcome, message, actor, ms) => {
        const e = { id: 'ev-' + Math.random().toString(36).slice(2, 8), event, outcome, message, duration_ms: ms, actor, created_at: new Date().toISOString() };
        (st.events[key(a)] ??= []).unshift(e);
        return e;
      };
      if (p === '/api/v1/analyzers' && req.method === 'GET') return json(res, { analyzers: st.items.map(withLast), total: st.items.length });
      if (p === '/api/v1/analyzers/events' && req.method === 'GET') {
        const a = { kind: url.searchParams.get('kind'), scope: url.searchParams.get('scope'), namespace: url.searchParams.get('namespace') ?? '', name: url.searchParams.get('name') };
        return json(res, { events: st.events[key(a)] ?? [], total: (st.events[key(a)] ?? []).length });
      }
      if ((p === '/api/v1/analyzers/test' || p === '/api/v1/analyzers/analyze') && req.method === 'POST') {
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => {
          const a = JSON.parse(body || '{}');
          const found = st.items.find((i) => key(i) === key(a));
          if (!found) return problem(res, 404, 'No such analyzer', undefined);
          if (p.endsWith('/analyze')) {
            if (!found.ready || !found.enabled) return json(res, { queued: 0 }, 202);
            ev(found, 'analysis', 'succeeded', 'Analysed 212 components: 7 findings, 2 new, 1 no longer reported', undefined, 1840);
            return json(res, { queued: 3 }, 202);
          }
          if (!found.ready) {
            const e = ev(found, 'test', 'failed', "The analyzer's spec is refused, so there is nothing to call: " + found.error, 'user:admin', 1);
            return json(res, { ok: false, outcome: 'failed', message: e.message, latency_ms: 1, event: e });
          }
          const ok = found.kind === 'sbom' || Math.random() > 0.35;
          const message = found.kind === 'sbom' ? '1,284,903 affected ranges in 6 ecosystems are loaded for the matcher'
            : ok ? 'Serving: Sonatype OSS Index 0.1.0, 9 package types'
            : 'Could not reach ' + found.target + ': nothing answers there (the Service or the pod is down, the port is wrong, or TLS does not match)';
          const detail = found.kind === 'sbom' ? { affected_ranges: '1284903', ecosystems: '6' } : { target: found.target, enabled: 'true', secure: 'false', ...(ok ? { answered_in_ms: '9', name: 'Sonatype OSS Index', version: '0.1.0', package_types: 'npm,maven,pypi,golang,cargo,nuget,gem,composer,cocoapods' } : {}) };
          const e = ev(found, 'test', ok ? 'succeeded' : 'failed', message, 'user:admin', ok ? 9 : 5003);
          return json(res, { ok, outcome: e.outcome, message, latency_ms: e.duration_ms, detail, event: e });
        });
        return;
      }
    }
    if (p === '/api/v1/parsers') return json(res, { parsers: PARSERS });
    if (p === '/api/v1/feeds/sync') {
      const feedParam = url.searchParams.get('feed') || 'all';
      feedRound = { at: Date.now(), only: url.searchParams.get('feed') };
      return json(res, { status: 'started', feed: feedParam, message: 'Feed synchronization initiated successfully', started_at: new Date().toISOString() }, 202);
    }
    if (p === '/api/v1/feeds/test-connection') {
      const feedParam = url.searchParams.get('feed');
      const allResults = [
        { name: 'cisa_kev', url: 'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json', reachable: true, status_code: 200, latency_ms: 64, message: 'Upstream reachable (HTTP 200 OK)' },
        { name: 'first_epss', url: 'https://epss.cyentia.com/epss_scores-current.csv.gz', reachable: true, status_code: 200, latency_ms: 110, message: 'Upstream reachable (HTTP 200 OK)' },
        { name: 'nvd', url: 'https://services.nvd.nist.gov/rest/json/cves/2.0', reachable: true, status_code: 200, latency_ms: 180, message: 'Upstream reachable (HTTP 200 OK)' },
        { name: 'osv', url: 'https://osv-vulnerabilities.storage.googleapis.com', reachable: true, status_code: 200, latency_ms: 85, message: 'Upstream reachable (HTTP 200 OK)' },
        { name: 'vulnrichment', url: 'https://github.com/cisagov/vulnrichment/archive/refs/heads/develop.zip', reachable: true, status_code: 302, latency_ms: 140, message: 'Upstream reachable (HTTP 302 OK)' },
        { name: 'exploitdb', url: 'https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv', reachable: true, status_code: 200, latency_ms: 95, message: 'Upstream reachable (HTTP 200 OK)' },
      ];
      const results = feedParam ? allResults.filter((r) => r.name === feedParam) : allResults;
      return json(res, { tested_at: new Date().toISOString(), results });
    }
    if (p === '/api/v1/gate-verdicts') {
      if (scenario === 'error') return problem(res, 500, 'The verdicts of the CI gate could not be read', '');
      const at = (min) => new Date(Date.now() - min * 60_000).toISOString();
      const [shop, billing] = APP_ROWS;
      const app = (a) => ({ id: a.id, name: a.name });
      const run = (i) => RUNS[i % RUNS.length].id;
      const v = (n, a, outcome, min, more = {}) => ({
        id: `9a7e0000-0000-4000-8000-00000000000${n}`, scan_source_id: 'c0000000-0000-4000-8000-000000000001', commit: `${n}f3a9c27d51b8e604a2c97d0b3e5f1846cad72${n}0`,
        repository: `github.com/acme/${a.slug}`, branch: `refs/pull/${410 + n}/merge`, pipeline_url: `https://ci.example.com/acme/${a.slug}/runs/${8800 + n}`,
        applications: [app(a)], runs: [run(n), run(n + 1)], expected: ['semgrep', 'trivy'], fail_on: 'high', outcome, reasons: [], new: 0, fixed: 0, existing: 41,
        blocking_count: 0, blocking: [], asked: 1, created_at: at(min), asked_at: at(min), ...more,
      });
      const items = dataMode === 'empty' ? [] : [
        v(6, shop, 'passed', 4, { new: 2, fixed: 1, reasons: ['no new or reactivated finding at high or above'] }),
        v(5, shop, 'blocked', 26, {
          commit: v(6, shop, 'passed', 0).commit.replace('6f3a', '5e1b'), branch: 'refs/pull/416/merge', new: 4, asked: 3, created_at: at(41), blocking_count: 3,
          reasons: ['2 new or reactivated finding(s) at high or above', '1 new or reactivated finding(s) blocked by the policy security/no-new-secrets: a secret must not be merged'],
          blocking: [
            { key: 'k1'.padEnd(64, '0'), title: 'SQL query built from request input', severity: 'critical', path: 'services/orders/search.go', run: run(5) },
            { key: 'k2'.padEnd(64, '0'), title: 'CVE-2026-2359 in multer 1.4.5', severity: 'high', path: 'package-lock.json', run: run(6), finding_id: ALL.find((r) => r.finding.title.includes('multer')).finding.id },
            { key: 'k3'.padEnd(64, '0'), title: 'API key in a test fixture', severity: 'medium', path: 'test/fixtures/payment.json', run: run(5), policy: 'security/no-new-secrets', reason: 'a secret must not be merged' },
          ],
        }),
        v(4, billing, 'run_failed', 95, { branch: 'main', runs: [run(4)], existing: 0, reasons: ['trivy: the run failed (parse_failed)'] }),
        v(3, billing, 'timed_out', 190, { applications: [], runs: [], branch: '', repository: '', pipeline_url: '', existing: 0, expected: ['trivy', 'sbom'], reasons: ['waiting for trivy: no run uploaded yet', 'waiting for sbom: no run uploaded yet', 'timeout'] }),
        v(2, billing, 'passed', 1500, { branch: 'release/2.8', fail_on: 'critical', fixed: 3 }),
      ];
      const q = url.searchParams;
      return json(res, { items: items.filter((x) => (!q.get('outcome') || x.outcome === q.get('outcome')) && (!q.get('application') || x.applications.some((a) => a.id === q.get('application')))) });
    }
    if (/^\/api\/v1\/jobs\/\d+\/retry$/.test(p) && req.method === 'POST') { retriedJobs.add(Number(p.split('/')[4])); res.writeHead(202); return res.end(); }
    if (/^\/api\/v1\/schedule\/\w+\/run$/.test(p) && req.method === 'POST') {
      const id = p.split('/')[4];
      if (id === 'retention') return json(res, { title: 'Too many requests', status: 429, detail: 'The task ran less than 5 minutes ago. Try again in 140 seconds.' }, 429);
      askedTasks.add(id);
      res.writeHead(202);
      return res.end();
    }
    if (p === '/api/v1/jobs') {
      const at = (s) => new Date(Date.now() + s * 1000).toISOString();
      const app = { shop: APP_ROWS[0], billing: APP_ROWS[1], store: APP_ROWS[2], platform: APP_ROWS[3] };
      const j = (id, kind, name, of, state, when, ms, more = {}) => ({
        id, kind, name, state, can_retry: state === 'failed', attempt: 1, max_attempts: 5, at: at(when), duration_ms: ms,
        ...(of ? { application_id: app[of].id, application_name: app[of].name, application_slug: app[of].slug } : {}), ...(kind === 'report' ? { run_id: RUNS[id % RUNS.length].id } : {}), ...more,
      });
      const recent = [
        j(41, 'report', 'trivy', 'shop', 'done', -40, 3200),
        j(42, 'notification', 'security-alerts', '', 'done', -65, 420),
        j(43, 'analysis', 'sonatype-oss-index', 'billing', 'retry', -190, undefined, { attempt: 2, next_try_at: at(170), error: 'The analyzer did not answer in 30 s.' }),
        j(44, 'analysis', 'rampart', 'shop', 'done', -260, 5400),
        j(45, 'report', 'sonarqube', 'store', 'done', -540, 1900),
        j(46, 'notification', 'on-call', '', 'failed', -1500, 800, { attempt: 8, max_attempts: 8, reason: 'credentials' }),
        j(47, 'report', 'semgrep', 'billing', 'done', -2200, 2600),
        j(48, 'report', 'sarif', 'platform', 'failed', -4100, 300, { error: 'The report ends in the middle of a value.' }),
      ];
      for (const [i, x] of recent.entries()) if (retriedJobs.has(x.id)) recent[i] = { ...x, state: 'done', can_retry: false, error: undefined, reason: undefined, at: at(-1) };
      const task = (id, every, last, ms, more = {}) => ({
        id, every_seconds: every, can_run: every > 300 && id !== 'feeds' && !askedTasks.has(id), requested_at: askedTasks.has(id) ? at(0) : undefined, state: 'idle', last_at: at(-last), last_ok: true, duration_ms: ms, next_at: at(every - last), steady_since: at(-86400 * 3),
        runs: every > 300 ? Array.from({ length: Math.floor((86400 - last) / every) + 1 }, (_, i) => ({ at: at(-last - i * every), ok: true })).reverse() : [], ...more,
      });
      const compliance = task('compliance', 21600, 5400, 2100, { last_ok: false, reason: 'database' });
      compliance.runs[compliance.runs.length - 1].ok = false;
      return json(res, {
        lanes: [
          { kind: 'report', running: 2, waiting: 9, retrying: 0, last: recent[0] },
          { kind: 'analysis', running: 1, waiting: 31, retrying: 1, last: recent[2] },
          { kind: 'notification', running: 0, waiting: 0, retrying: 0, last: recent[1] },
        ],
        running: [
          j(31, 'analysis', 'trivy', 'store', 'running', -130), j(32, 'report', 'checkov', 'platform', 'running', -70), j(33, 'report', 'grype', 'shop', 'running', -8),
        ],
        recent,
        schedule: [
          task('acceptances', 900, 300, 300), task('analyses', 60, 20, 200), compliance, task('deadlines', 900, 420, 11000), task('dedup', 300, 130, 900), task('exceptions', 300, 130, 200),
          task('feeds', 21600, 14400, 252000), task('package_versions', 600, 250, 74000), task('report_ingest', 30, 12, 60), task('reports', 60, 50, 100),
          task('retention', 21600, 9000, 41000), task('tickets', 60, 35, 900),
        ],
      });
    }
    if (p === '/api/v1/feeds') return json(res, withFeedRound({
      interval_seconds: 21_600,
      retry_seconds: 1_800,
      mirror: {
        egress: 'allow',
        storageMode: 'lightweight',
        kev: { url: 'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json' },
        epss: { url: 'https://epss.cyentia.com/epss_scores-current.csv.gz' },
        nvd: { url: 'https://services.nvd.nist.gov/rest/json/cves/2.0' },
        osv: { url: 'https://osv-vulnerabilities.storage.googleapis.com' },
      },
      items: [
        {
          name: 'cisa_kev',
          display_name: 'CISA KEV',
          category: 'Threat Intelligence',
          description: 'Known Exploited Vulnerabilities catalog published by CISA tracking actively exploited CVEs.',
          url: 'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json',
          is_mirror: false,
          enabled: true,
          status: 'success',
          records: 1284,
          last_sync: new Date(Date.now() - 3600000).toISOString(),
          error: null,
        },
        {
          name: 'first_epss',
          display_name: 'FIRST EPSS',
          category: 'Exploit Prediction',
          description: 'Exploit Prediction Scoring System probabilities estimating likelihood of active exploitation.',
          url: 'https://epss.cyentia.com/epss_scores-current.csv.gz',
          is_mirror: false,
          enabled: true,
          status: 'success',
          records: 245100,
          last_sync: new Date(Date.now() - 3600000).toISOString(),
          error: null,
        },
        {
          name: 'nvd',
          display_name: 'NVD (National Vulnerability Database)',
          category: 'Vulnerability Database',
          description: 'NIST National Vulnerability Database CVE records, CVSS severity metrics, and CWE mappings.',
          url: 'https://services.nvd.nist.gov/rest/json/cves/2.0',
          is_mirror: false,
          enabled: true,
          status: 'success',
          records: 250412,
          last_sync: new Date(Date.now() - 7200000).toISOString(),
          error: null,
        },
        {
          name: 'osv',
          display_name: 'OSV (Open Source Vulnerabilities)',
          category: 'Package Advisories',
          description: 'Open Source Vulnerabilities database covering open-source package registries and ecosystems.',
          url: 'https://osv-vulnerabilities.storage.googleapis.com',
          is_mirror: false,
          enabled: true,
          status: 'success',
          records: 48920,
          last_sync: new Date(Date.now() - 7200000).toISOString(),
          error: null,
          ecosystems: [{ name: 'npm', loaded: true, records: 31204 }, { name: 'Go', loaded: true, records: 5410 }, { name: 'Maven', loaded: true, records: 6832 }, { name: 'PyPI', loaded: true, records: 5474 }, { name: 'Alpine', loaded: false, records: 0 }],
        },
      ],
    }));
    // Each connector carries the catalogue's kind, as Go does (docs/50); a type the catalogue does not list has none.
    if (p === '/api/v1/connectors') return json(res, { items: [...CONNECTORS.map((c) => ({ ...c, kind: CONNECTOR_KIND[c.type] ?? '' })), { name: 'chat-sec', type: 'plugin', kind: 'notifier', direction: 'outbound', enabled: true, managed_by: 'resource',
      spec: { plugin: { name: 'google-chat' } }, status: { conditions: [{ type: 'Connected', status: 'Unknown', reason: 'NotProbed', message: 'A declarative notifier has no check request; the first delivery tests it' }] } }] });
    // D94: tools installed as data.
    if (p === '/api/v1/integration-packages') return json(res, { items: [
      { name: 'google-chat', kind: 'notifier', runtime: 'declarative', version: '1.0.0', description: 'Posts to a Google Chat space', egress: ['chat.googleapis.com'],
        secrets: ['webhookUrl'], config: [], used_by: ['chat-sec'], updated_at: new Date().toISOString() },
      { name: 'pip-audit', kind: 'parser', runtime: 'mapping', version: '1.0.0', description: 'Declarative mapping parser for pip-audit.', egress: [], secrets: [], config: [], used_by: [], updated_at: new Date().toISOString() },
      { name: 'acme-dast', kind: 'parser', runtime: 'mapping', version: '0.2.0', egress: [], secrets: [], config: [], used_by: [],
        error: 'records: expression "$.alerts[*]" does not compile: unexpected token "*"', updated_at: new Date().toISOString() },
      { name: 'redmine', kind: 'tracker', runtime: 'declarative', version: '0.3.0', egress: [], secrets: [], config: [], used_by: [],
        error: 'kind "tracker": declarative trackers are replaced by gRPC tracker containers; use ClusterExternalTracker or ExternalTracker', updated_at: new Date().toISOString() },
    ] });
    // D82: the catalogue and the dry run. The real server builds the catalogue from the Go types and validates with
    // the operator's own rules; the mock answers enough for the page to be exercised.
    if (p === '/api/v1/connectors/catalogue') return json(res, { items: [
      { type: 'externalTracker', name: 'External tracker container', kind: 'tracker', directions: ['outbound', 'bidirectional'], description: 'Delegates ticketing to an external gRPC TrackerService container.',
        config_key: 'externalTracker', config_schema: { type: 'object' }, secrets: [{ field: 'secrets.<name>', holds: 'tracker API token', purpose: 'calls upstream tracker API' }],
        example: 'apiVersion: rampart.aspm.dev/v1alpha1\nkind: Connector\nmetadata: {name: jira-container-binding, namespace: <tenant-namespace>}\nspec:\n  type: externalTracker\n  externalTracker:\n    trackerRef: {scope: cluster, name: jira-tracker}\n    defaultProject: SEC\n' },
      { type: 'jira', name: 'Jira Cloud', kind: 'tracker', directions: ['outbound', 'bidirectional'], description: 'Opens Jira Cloud issues for findings.',
        config_key: 'jira', config_schema: { type: 'object' }, secrets: [{ field: 'credentialsSecretRef', holds: 'email:apiToken', purpose: 'calls the Jira API' }],
        example: 'apiVersion: rampart.aspm.dev/v1alpha1\nkind: Connector\nmetadata: {name: jira-sec, namespace: <tenant-namespace>}\nspec:\n  type: jira\n  jira:\n    url: https://example.atlassian.net\n    credentialsSecretRef: {name: jira-sec-creds, key: token}\n    defaultProject: SEC\n' },
      { type: 'slack', name: 'Slack', kind: 'notifier', directions: ['outbound'], description: 'Posts notifications.',
        config_key: 'slack', config_schema: { type: 'object' }, secrets: [{ field: 'tokenSecretRef', holds: 'bot token', purpose: 'posts messages' }],
        example: 'kind: Connector\nmetadata: {name: slack-appsec}\nspec:\n  type: slack\n' },
      { type: 'webhook', name: 'Generic webhook', kind: 'notifier', directions: ['outbound'], description: 'Sends signed JSON (CloudEvents or raw) to an HTTPS endpoint.',
        config_key: 'webhook', config_schema: { type: 'object' }, secrets: [{ field: 'secretRef', holds: 'the HMAC key', purpose: 'signs each delivery' }],
        example: 'kind: Connector\nmetadata: {name: siem-webhook}\nspec:\n  type: webhook\n' },
      { type: 'plugin', name: 'Installed package', kind: 'notifier', directions: ['outbound'], description: 'Any notifier described by an IntegrationPackage installed in this namespace (D94).',
        config_key: 'plugin', config_schema: { type: 'object' }, secrets: [{ field: 'secrets.<name>', holds: 'each secret the package declares', purpose: 'read by the package templates' }],
        example: 'kind: Connector\nmetadata: {name: chat-sec}\nspec:\n  type: plugin\n  plugin: {name: google-chat}\n' },
    ] });
    if (p === '/api/v1/connectors/validate' && req.method === 'POST') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const resource = JSON.parse(body || '{}').resource ?? '';
        json(res, /kind:\s*Connector/.test(resource) ? { valid: true } : { valid: false, reason: 'InvalidSpec', error: 'the first document must be a Connector' });
      });
      return;
    }
    // GET /api/v1/stream (D91): open, with a heartbeat, so the UI does not fall back to polling in the mock.
    if (p === '/api/v1/stream') {
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
      res.write('retry: 5000\n\n');
      const beat = setInterval(() => res.write(': ping\n\n'), 15_000);
      req.on('close', () => clearInterval(beat));
      return;
    }
    // The screen of a tracker (D282): a Jira with a few people, as its container would describe it.
    const trackerScreen = /^\/api\/v1\/ticket-trackers\/([^/]+)\/(screen|lookup|suggestions|mappings|preview|test-ticket|pages\/[^/]+(?:\/actions\/[^/]+)?)$/.exec(p);
    if (trackerScreen) {
      const PEOPLE = [['5b10a1', 'Omar A.', 'omar@acme.example'], ['5b10a2', 'Lina K.', 'lina@acme.example'], ['5b10a3', 'Sam R.', ''], ['5b10a4', 'Sam T.', ''], ['5b10a5', 'Noor H.', '']].map(([id, name, hint]) => ({ id, name, hint, exact: false }));
      const PROJECTS = [['PAY', 'Payments'], ['ID', 'Identity'], ['SEC', 'Security'], ['WEB', 'Web shop']].map(([id, name]) => ({ id, name, hint: id, exact: false }));
      const PRIORITIES = [['1', 'Highest'], ['2', 'High'], ['3', 'Medium'], ['4', 'Low'], ['5', 'Lowest']].map(([id, name]) => ({ id, name, exact: false }));
      const list = (kind) => (kind === 'person' ? PEOPLE : kind === 'severity' ? PRIORITIES : PROJECTS);
      const at = new Date(Date.now() - 86400000).toISOString();
      globalThis.__mappings ??= [
        { kind: 'person', source: 'lina@acme.example', target: '5b10a2', target_name: 'Lina K.', origin: 'screen', by: 'user:sara@acme.example', at },
        { kind: 'person', source: 'noor@acme.example', target: '5b10a5', origin: 'resource' },
        { kind: 'team', source: 'payments', target: 'PAY', target_name: 'Payments', origin: 'screen', by: 'user:sara@acme.example', at },
        { kind: 'severity', source: 'critical', target: '1', target_name: 'Highest', origin: 'screen', by: 'user:sara@acme.example', at },
      ];
      const rowsOf = (kind, values) => values.map(([source, open]) => ({ source, open, mapping: globalThis.__mappings.find((m) => m.kind === kind && m.source === source) }));
      const what = trackerScreen[2];
      if (what === 'screen') return json(res, { name: decodeURIComponent(trackerScreen[1]), supported: true, place: 'acme.atlassian.example, project SEC', preview: true, kinds: [
        { kind: 'person', title: 'Assignee', automatic: true, more: false, help: "Who in Jira gets the ticket of somebody's finding. Jira is asked for the e-mail address.", when_empty: 'The ticket has no assignee and names the owner in its text.', rows: rowsOf('person', [['omar@acme.example', 12], ['sam@acme.example', 9], ['lina@acme.example', 4], ['noor@acme.example', 2], ['ci-bot@acme.example', 1]]) },
        { kind: 'team', title: 'Project', automatic: false, more: false, help: 'The Jira project that gets the tickets of a team.', when_empty: 'The ticket goes to SEC.', rows: rowsOf('team', [['payments', 16], ['identity', 7], ['platform', 3]]) },
        { kind: 'application', title: 'Project', automatic: false, more: false, help: 'The Jira project that gets the tickets of an application. It counts before the project of the team.', when_empty: 'The project of the team. Without one: The ticket goes to SEC.', rows: rowsOf('application', [['Payments API', 14], ['Web shop', 8]]) },
        { kind: 'severity', title: 'Priority', automatic: false, more: false, help: 'The Jira priority of a ticket.', when_empty: 'Jira sets its own default.', rows: rowsOf('severity', [['critical', 6], ['high', 15], ['medium', 40], ['low', 21]]) },
      ], pages: [
        { id: 'projects', title: 'Projects', help: 'Whether Jira would take a ticket in each project that is used.' },
        { id: 'followers', title: 'Followers', help: 'Jira gives a ticket to one person. Here others can follow it.' },
      ] });
      if (what === 'pages/projects') return json(res, { actions: [], blocks: [{ table: { more: false, columns: ['Project', 'Tickets', 'Assignee', 'Priority'], rows: [
        ['SEC', ['Can be opened', 'good'], ['Set'], ['Set']], ['PAY', ['Can be opened', 'good'], ['Set'], ['Not in this project, left out', 'warning']],
        ['WEB', ['It asks for fields that Rampart does not always send: Component. Set them in customFields', 'bad'], [''], ['']],
      ].map(([id, ...cells]) => ({ id, cells: [{ text: id, link: `https://acme.atlassian.example/browse/${id}` }, ...cells.map(([text, tone]) => ({ text, tone }))] })) } }] });
      if (what === 'pages/followers') return json(res, { blocks: [{ text: 'Whoever follows a ticket gets a message from Jira about each change. The person must be allowed to see the project.' }], actions: [{ id: 'follow', title: 'Add a follower', on_row: false, fields: [
        { name: 'ticket', title: 'Ticket', help: 'Its key, as SEC-104. Only tickets that Rampart opened.', kind: 'text', required: true }, { name: 'person', title: 'Person', kind: 'lookup', lookup: 'person', required: true }] }] });
      if (what === 'lookup') {
        const s = (url.searchParams.get('search') ?? '').toLowerCase();
        return json(res, { choices: list(url.searchParams.get('kind')).filter((c) => `${c.name} ${c.hint ?? ''}`.toLowerCase().includes(s)), more: false });
      }
      let raw = '';
      req.on('data', (c) => (raw += c));
      req.on('end', () => {
      const body = JSON.parse(raw || '{}');
      if (what === 'suggestions') return json(res, { items: body.values.map((v) => ({ source: v, more: false, choices: body.kind === 'person'
        ? PEOPLE.filter((c) => c.name.toLowerCase().startsWith(v.split('@')[0])).map((c) => ({ ...c, exact: c.hint === v }))
        : list(body.kind).map((c) => ({ ...c, exact: c.name.toLowerCase() === v.toLowerCase() })) })) });
      if (what === 'mappings') {
        globalThis.__mappings = globalThis.__mappings.filter((m) => m.kind !== body.kind || m.source !== body.source);
        if (body.target !== null) globalThis.__mappings.push({ ...body, origin: 'screen', by: 'user:sara@acme.example', at: new Date().toISOString() });
        res.writeHead(204); res.end(); return;
      }
      if (what.endsWith('/actions/follow')) return json(res, { message: `The person follows ${body.values.ticket} now.`, link: `https://acme.atlassian.example/browse/${body.values.ticket}` });
      if (what === 'test-ticket') return json(res, { ref: 'SEC-219', url: 'https://acme.atlassian.example/browse/SEC-219', closed: true });
      const f = ALL.find((r) => r.finding.id === body.finding_id)?.finding ?? ALL[0].finding;
      return json(res, { title: f.title, body: `${f.description ?? 'User input reaches a query without being escaped.'}\nSeverity: ${f.severity}\nhttps://rampart.acme.example/t/acme/findings/${f.id}`, notes: [], fields: [
        { name: 'Project', value: 'PAY', because: 'team payments' }, { name: 'Type', value: 'Bug' }, { name: 'Priority', value: 'Highest', because: `severity ${f.severity}` },
        { name: 'Assignee', value: 'Omar A.', because: 'omar@acme.example' }, { name: 'Labels', value: `rampart-${f.id}` },
      ] });
      });
      return;
    }
    if (p === '/api/v1/ticket-trackers/retry' && req.method === 'POST') { trackerTried = true; res.writeHead(202); res.end(); return; }
    if (p === '/api/v1/ticket-trackers/held' && req.method === 'POST') { ticketsDecided = true; return json(res, { tickets: 14 }); }
    if (/^\/api\/v1\/groups\/[^/]+\/ticket$/.test(p) && req.method === 'POST') return json(res, { ticket: { status: 'reserved' } }, 202);
    if (p === '/api/v1/held-closes') return json(res, { items: HELD_CLOSES });
    if (p === '/api/v1/groups' && req.method === 'POST') return json(res, GROUPS[0], 201);
    if (p === '/api/v1/groups') return json(res, { groups: url.searchParams.get('finding') ? GROUPS.slice(0, 1) : GROUPS });
    if (/^\/api\/v1\/groups\/[^/]+$/.test(p) && req.method === 'PATCH') return json(res, GROUPS[0]);
    const groupMatch = /^\/api\/v1\/groups\/([^/]+)$/.exec(p);
    if (groupMatch && req.method === 'GET') {
      const group = GROUPS.find((g) => g.id === decodeURIComponent(groupMatch[1]));
      return group ? json(res, { group, finding_ids: ALL.slice(0, group.member_count).map((r) => r.finding.id), applications: group.id === 'grp-001' ? GROUP_APPS : GROUP_APPS.slice(0, 1) }) : problem(res, 404, 'Not found', 'No such group.');
    }
    // Nothing configured, as on a fresh install: the screens show their empty state.
    if (req.method === 'GET') {
      if (p === '/api/v1/hierarchy') {
        const unit = (id, parent_id, path, name, app_count, open, risk_score, sla_breached, more = {}) => ({ id, parent_id, path, name, app_count, children_count: 0, open, risk_score, sla_breached, ...more });
        return json(res, { items: dataMode === 'empty' ? [] : [
          unit('u1', undefined, 'fintech', 'Financial services', 4, { critical: 3, high: 11, medium: 24, low: 9 }, 910, 4, { resource: 'acme/fintech', tags: ['cost-centre:4100'], children_count: 2 }),
          unit('u2', 'u1', 'fintech.cards', 'Cards', 1, { critical: 0, high: 2, medium: 5, low: 4 }, 640, 0, { resource: 'acme/cards' }),
          unit('u3', 'u1', 'fintech.payments', 'Payments', 3, { critical: 3, high: 9, medium: 19, low: 5 }, 910, 4, { resource: 'acme/payments', tags: ['pci'] }),
          unit('u4', undefined, 'platform', 'Platform', 2, { critical: 0, high: 1, medium: 7, low: 12 }, 520, 1),
          unit('u5', undefined, 'research', 'Research', 0, { critical: 0, high: 0, medium: 0, low: 0 }, 0, 0, { resource: 'acme/research' }),
        ] });
      }
      if (p === '/api/v1/snapshots') return json(res, { configured: true, items: snapshots(url.searchParams) });
      if (/^\/api\/v1\/(applications|findings)\/[^/]+\/running$/.test(p)) return json(res, scenario === 'populated' ? { items: p.includes('/findings/') ? RUNNING.slice(0, 1) : RUNNING, configured: true } : { items: [], configured: false });
      if (p === '/api/v1/ticket-trackers') return json(res, { configured: true, items: scenario === 'populated' ? [
        { name: 'payments-tickets', namespace: 'payments', spec: { trackerRef: { scope: 'cluster', name: 'jira-tracker' }, defaultProject: 'SEC' }, status: { conditions: [{ type: 'Ready', status: 'True', message: 'Project SEC accepts tickets' }], webhookURL: '/hooks/tracker/01a2a51d-0484-720d-a740-5b1f0c7e9d21' } },
      ] : [], states: scenario === 'populated' ? [
        { connector: 'payments-tickets', active: true, can_find: true, can_assign: true, band: 'critical', started_at: new Date(Date.now() - 9 * 86400000).toISOString(), held: ticketsDecided ? 0 : 14, before: 212, last_read_at: new Date(Date.now() - 4 * 60000).toISOString(), last_hook_at: new Date(Date.now() - 9 * 60000).toISOString(), health: trackerTried ? { state: 'working' } : { state: 'paused', message: 'jira create issue returned 401: the token has ended', since: new Date(Date.now() - 3 * 3600000).toISOString(), tries: 4, next_try_at: new Date(Date.now() + 22 * 60000).toISOString() } },
      ] : [] });
      if (p === '/api/v1/report-ingests') return json(res, { items: scenario === 'populated' ? REPORT_INGESTS() : [] });
      if (p === '/api/v1/cluster-sources') return json(res, { items: scenario === 'populated' ? CLUSTER_SOURCES : [], configured: true });
      if (p === '/api/v1/exceptions') return json(res, { items: scenario === 'populated' ? EXCEPTIONS : [], configured: true });
      if (p === '/api/v1/reports') return json(res, scenario === 'populated' ? {
        schedules: [
          { namespace: 'acme', name: 'monthly', title: 'Monthly security report', schedule: '0 7 1 * *', days: 30, connectors: ['ciso-mail', 'security-slack'], next: '2027-01-01T07:00:00Z' },
          { namespace: 'acme', name: 'payments', title: 'Payments, every week', schedule: '0 6 * * 1', days: 7, applications: ['Payments API', 'Web shop'], connectors: ['ciso-mail'], next: '2026-12-28T06:00:00Z' },
          { namespace: 'acme', name: 'board', title: 'For the board', schedule: '@yearly', days: 180, connectors: ['ciso-mail'], suspended: true },
        ],
        items: [
          { id: '01a2a51d-0484-720d-a740-000000000001', reference: 'SR-2026-12-21-00000001', source: 'acme/payments', title: 'Payments, every week', due_at: '2026-12-21T06:00:00Z', from: '2026-12-14T06:00:10Z', to: '2026-12-21T06:00:10Z', applications: ['Payments API', 'Web shop'], connectors: ['ciso-mail'], size: 48211, created_at: '2026-12-21T06:00:10Z' },
          { id: '01a2a51d-0484-720d-a740-000000000002', reference: 'SR-2026-12-14-00000002', source: 'acme/payments', title: 'Payments, every week', due_at: '2026-12-14T06:00:00Z', from: '2026-12-07T06:00:10Z', to: '2026-12-14T06:00:10Z', applications: ['Payments API', 'Web shop'], connectors: ['ciso-mail'], size: 0, error: 'there is no application Web shop', created_at: '2026-12-14T06:00:10Z' },
          { id: '01a2a51d-0484-720d-a740-000000000003', reference: 'SR-2026-12-01-00000003', source: 'acme/monthly', title: 'Monthly security report', due_at: '2026-12-01T07:00:00Z', from: '2026-11-01T07:00:20Z', to: '2026-12-01T07:00:20Z', connectors: ['ciso-mail', 'security-slack'], size: 57464, error: 'no connector that sends messages is named security-slack', created_at: '2026-12-01T07:00:20Z' },
        ] } : { schedules: [], items: [] });
      if (p === '/api/v1/dedup-policies') return json(res, scenario === 'populated' ? { configured: true, set_aside: 37, items: [
        { origin: 'cluster', name: 'packages-only', ref: 'cluster:packages-only', decides: false, cross_tool: { enabled: true } },
        { origin: 'tenant', namespace: 'payments', name: 'one-issue', ref: 'payments/one-issue', decides: true, cross_tool: { enabled: true, categories: ['sca', 'sast'] } },
      ] } : { configured: true, set_aside: 0, items: [] });
      if (p === '/api/v1/automation-policies') return json(res, { items: scenario === 'populated' ? AUTOMATION : [], configured: true });
      if (p === '/api/v1/automation-policies/matches') return json(res, { items: automationMatches(url.searchParams.get('policy')) });
      if (p === '/api/v1/identity-providers') {
        return json(res, { configured: true, items: dataMode === 'empty' ? [] : [
          { id: 'idp-1', scope: 'tenant', name: 'okta', display_name: 'Okta', type: 'oidc', enabled: true, issuer: 'https://acme.okta.example', email_domains: ['acme.example'],
            scim: { endpoint: '/scim/v2/acme/okta', users: 412, switched_off: 37, groups: 18, last_change: new Date(Date.now() - 42 * 60000).toISOString() } },
          { id: 'idp-2', scope: 'cluster', name: 'corp-saml', display_name: 'Corporate SAML', type: 'saml', enabled: true, entity_id: 'https://sso.acme.example/saml/metadata', saml_metadata_endpoint: '/auth/saml/corp-saml/metadata' },
        ] });
      }
      if (p === '/api/v1/sessions' || p === '/api/v1/tokens') {
        const h = (n) => new Date(Date.now() + n * 3600000).toISOString();
        const items = (p === '/api/v1/sessions' ? [
          { id: 'se1', person: 'sara@acme.example', provider: 'okta', signed_in_at: h(-3), last_seen_at: h(-0.01), expires_at: h(21), current: true },
          { id: 'se2', person: 'omar@acme.example', provider: 'okta', signed_in_at: h(-7), last_seen_at: h(-0.4), expires_at: h(17), current: false },
          { id: 'se3', person: 'lina@acme.example', provider: 'okta', signed_in_at: h(-20), last_seen_at: h(-5), expires_at: h(4), current: false },
          { id: 'se4', person: 'admin@rampart.local', signed_in_at: h(-1), last_seen_at: h(-0.8), expires_at: h(23), current: false },
        ] : [
          { id: 'to1', kind: 'person', name: 'sara@acme.example', role: 'admin', created_at: h(-90), last_used_at: h(-0.3), expires_at: h(630), current: false },
          { id: 'to2', kind: 'person', name: 'omar@acme.example', role: 'maintainer', created_at: h(-500), last_used_at: h(-190), expires_at: h(220), current: false },
          { id: 'to3', kind: 'server', name: 'admin@rampart.local', role: 'admin', created_at: h(-2000), expires_at: h(6760), current: false },
          { id: 'to4', kind: 'pipeline', name: 'github:acme/checkout', role: 'ingest', scan_source: 'github-checkout', created_at: h(-0.1), last_used_at: h(-0.05), expires_at: h(0.15), current: false },
        ]).filter((x) => dataMode !== 'empty' && !ended.has(x.id));
        return json(res, { everyone: true, total: items.length, items });
      }
      if (p === '/api/v1/assistants') {
        const h = (n) => new Date(Date.now() + n * 3600000).toISOString();
        return json(res, { url: 'https://rampart.acme.example/mcp', everyone: true, items: dataMode === 'empty' ? [] : [
          { id: 'as1', client: 'Desktop assistant', address: 'http://127.0.0.1:43110/callback', person: 'sara@acme.example', may_write: true, created_at: h(-70), last_used_at: h(-0.2), expires_at: h(650) },
          { id: 'as2', client: 'Team assistant', address: 'https://assistant.example/mcp/callback', person: 'omar@acme.example', may_write: false, created_at: h(-400), last_used_at: h(-30), expires_at: h(320) },
          { id: 'as3', client: '', address: 'http://localhost:9000/cb', person: 'lina@acme.example', may_write: false, created_at: h(-1), expires_at: h(719) },
        ] });
      }
      if (p === '/api/v1/people') {
        const h = (n) => new Date(Date.now() - n * 3600000).toISOString();
        const all = dataMode === 'empty' ? [] : [
          { id: 'pe1', name: 'Lina Example', email: 'lina@acme.example', role: 'viewer', state: 'active', provider: 'okta', groups: ['payments-devs'], last_sign_in: h(5) },
          { id: 'pe2', name: 'Local administrator', email: 'admin', role: 'admin', state: 'active', groups: [], last_sign_in: h(900) },
          { id: 'pe3', name: 'Omar Example', email: 'omar@acme.example', role: 'viewer', state: 'active', provider: 'okta', groups: ['payments-devs', 'release-managers', 'security'], last_sign_in: h(26) },
          { id: 'pe4', name: 'Sara Example', email: 'sara@acme.example', role: 'owner', state: 'active', provider: 'okta', groups: ['security'], last_sign_in: h(1) },
          { id: 'pe5', name: 'Tarek Example', email: 'tarek@acme.example', state: 'waiting', provider: 'okta', groups: ['audit-team'] },
          { id: 'pe6', name: 'Yara Example', email: 'yara@acme.example', state: 'off', provider: 'okta', groups: [] },
        ];
        const find = (url.searchParams.get('q') ?? '').toLowerCase();
        const items = all.filter((x) => `${x.name} ${x.email}`.toLowerCase().includes(find));
        return json(res, { items, total: items.length, next_cursor: '' });
      }
      if (p === '/api/v1/registries' || p === '/api/v1/component-policies') {
        return json(res, { items: [], configured: true });
      }
      if (p === '/api/v1/coverage') {
        return json(res, { window_days: Number(url.searchParams.get('days')) || 30, required: ['sast', 'sca', 'secret', 'container'], items: [] });
      }
      if (p === '/api/v1/licenses') {
        return json(res, {
          list_version: '3.29.0',
          released_at: '2026-01-01',
          items: [
            { id: 'Apache-2.0', name: 'Apache License 2.0', osi_approved: true, fsf_libre: true, deprecated: false },
            { id: 'MIT', name: 'MIT License', osi_approved: true, fsf_libre: true, deprecated: false },
          ],
        });
      }
      if (/^\/api\/v1\/applications\/[^/]+\/provenance$/.test(p)) return json(res, { configured: false, issuers: [], items: [] });
      // Who answers for an application (D176, D186, D193). Billing sent no file, and its resource names no team.
      const ownMatch = /^\/api\/v1\/applications\/([^/]+)\/(codeowners|catalog-info)$/.exec(p);
      if (ownMatch) {
        const bare = dataMode === 'empty' || ownMatch[1].endsWith('2');
        const sent = { updated_by: 'ci:github/acme/checkout', updated_at: day(1) };
        if (ownMatch[2] === 'codeowners') return json(res, bare ? { content: '', rules: [], invalid_lines: [] } : {
          content: '# Who reviews what\n*                 @acme/payments\n/deploy/          @acme/platform sara@acme.example\n!/vendor/\n/docs/generated/\n*.tf              @acme/platform\n',
          rules: [
            { line: 2, pattern: '*', owners: ['@acme/payments'] },
            { line: 3, pattern: '/deploy/', owners: ['@acme/platform', 'sara@acme.example'] },
            { line: 5, pattern: '/docs/generated/', owners: [] },
            { line: 6, pattern: '*.tf', owners: ['@acme/platform'] },
          ],
          invalid_lines: [4], ...sent,
        });
        const shop = { ref: 'component:default/checkout', kind: 'Component', name: 'checkout', owner: 'group:default/payments', type: 'service', lifecycle: 'production', system: 'system:default/shop' };
        return json(res, bare ? { content: '', entities: [] } : {
          content: 'apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata:\n  name: checkout\nspec:\n  type: service\n  lifecycle: production\n  owner: payments\n  system: shop\n',
          entity: shop, entities: [shop], team: 'payments', team_source: 'resource', on_call: 'payments-oncall@acme.example', labels: { tier: '1', 'cost-center': 'cc-4410' }, ...sent,
        });
      }
      const releasesMatch = /^\/api\/v1\/applications\/([^/]+)\/releases$/.exec(p);
      if (releasesMatch) return json(res, { application: decodeURIComponent(releasesMatch[1]), track: 'main', patterns: [], releases: [] });
    }
    if (p === '/api/v1/views') return json(res, { views: VIEWS });
    if (p === '/api/v1/roles') {
      const of = (r) => ROLES.items.find((x) => x.role === r).permissions;
      return json(res, { permissions: ROLES.permissions, items: [...ROLES.items, ...(dataMode === 'empty' ? [] : [
        { role: 'custom:auditor', display_name: 'Auditor', description: 'Reads everything, the audit log and the raw reports, and changes nothing.', custom: true, extends: 'viewer', permissions: [...of('viewer'), 'reports.download', 'audit.read'], resource: 'acme/auditor' },
        { role: 'custom:release-manager', display_name: 'Release manager', custom: true, extends: 'triager', permissions: [...of('triager'), 'acceptances.decide', 'closes.decide'], resource: 'acme/release-manager', error: 'permissions[2]: there is no permission "release.approve"' },
      ])] });
    }
    if (p === '/api/v1/retention') {
      const row = (name, value, set_by = 'configuration') => ({ name, value, set_by });
      return json(res, { enabled: true, resources: ['cluster/default', 'acme/default'], problems: dataMode === 'empty' ? [] : [{ resource: 'acme/default', error: 'retention.resolvedFindingsDays is 90 days; the minimum is 180 (trends look back 180 days), or 0 to keep for ever' }], periods: [
        row('resolvedFindingsDays', 0, 'tenant'), row('occurrencesDays', 180), row('rawReportsDays', 30, 'tenant'), row('secretReportsDays', 7), row('runResultsDays', 30),
        row('sboms.maxAgeDays', 400), row('sboms.keepPerTrack', 50), row('eventsDays', 1095, 'cluster'), row('auditDays', 2555, 'cluster')] });
    }
    if (p === '/api/v1/limits') {
      const resets = new Date(Math.ceil((Date.now() + 1) / 3_600_000) * 3_600_000).toISOString();
      return json(res, { uploads_per_hour: { limit: 500, used: scenario === 'populated' ? 132 : 0, set_by: 'tenant', resets_at: resets }, report_bytes: { limit: 536870912, set_by: 'platform' }, requests_per_second: 50 });
    }
    if (p === '/api/v1/settings') return json(res, { riskAcceptanceApproval: true, riskAcceptanceMaxDays: 90 });
    if (p === '/api/v1/scoring' && req.method === 'GET') {
      return json(res, {
        product: 'Rampart',
        version: '0.3.24',
        customised: true,
        risk: {
          base: { critical: 100, high: 70, medium: 40, low: 10, info: 0 },
          bands: { critical: 800, high: 600, medium: 300 },
          factors: [
            {
              name: 'IN_KEV',
              when: 'finding.in_kev == true',
              points: 300,
              reason: 'Known exploited in the wild',
              group: 'threat',
            },
            {
              name: 'PRODUCTION_ENV',
              when: "app.environment == 'production'",
              points: 60,
              reason: 'Running in live production',
              group: 'context',
            },
            {
              name: 'HAS_VPN_REDUCTION',
              when: 'has(app.attributes.has_vpn) && app.attributes.has_vpn == true',
              points: -80,
              reason: 'Protected by enterprise VPN perimeter',
              group: 'reduction',
            },
          ],
        },
        sla: {
          matrix: {
            critical: { critical: 7, high: 14, medium: 30, low: 60 },
            high: { critical: 14, high: 30, medium: 60, low: 90 },
            medium: { critical: 30, high: 60, medium: 90, low: 120 },
            low: { critical: 60, high: 90, medium: 120, low: 180 },
          },
          kevDueDate: true,
          maxDays: 90,
          startFrom: 'first_observed',
          restartOnReactivation: false,
          pauseDuringRiskAcceptance: true,
          decisions: { when: 'vuln.id.startsWith("CVE-")', table: [
            { name: '3-days-forensic', title: '3 days and forensic triage', when: 'vuln.kev && vuln.technical_impact != "partial" && (app.internet_facing || vuln.automatable == "yes")', days: 3, reason: 'Exploited, gives total control, and is exposed or can be automated. The asset also needs a forensic triage.' },
            { name: '3-days', title: '3 days', when: 'app.internet_facing && vuln.automatable == "yes" && (vuln.kev || vuln.technical_impact != "partial")', days: 3, reason: 'Exposed and can be automated, and is exploited or gives total control.' },
            { name: '14-days', title: '14 days', when: 'vuln.kev || (app.internet_facing && (vuln.automatable == "yes" || vuln.technical_impact != "partial"))', days: 14, reason: 'Exploited, or exposed with a serious way to use it.' },
            { name: '60-days', title: '60 days', when: 'app.internet_facing || vuln.automatable == "yes"', days: 60, reason: 'Exposed, or can be automated, with no known exploitation.' },
            { name: 'next-upgrade', title: 'With the next upgrade', when: 'true', noDeadline: true, reason: 'Not exploited, not exposed, and cannot be automated. It is fixed when the asset is next upgraded or rebuilt.' },
          ] },
        },
        environments: ['production', 'staging', 'development', 'sandbox'],
        application_types: ['web', 'api', 'mobile', 'backend', 'desktop', 'embedded'],
      });
    }
    if (/^\/api\/v1\/assets\/[^/]+\/analyze$/.test(p) && req.method === 'POST') return json(res, { queued: 2 }, 202);
    if (p === '/api/v1/inventory') return json(res, { assets: INVENTORY });
    if (p === '/api/v1/vulnerabilities') {
      const many = dataMode === 'empty' ? [] : [
        { id: 'CVE-2024-3094', title: 'Malicious code in xz-utils', severity: 'critical', risk_score: 1000, cvss_score: 10.0, epss_score: 0.862, kev: false, applications: 1, assets: 1, open_findings: 1 },
        { id: 'CVE-2021-44228', title: 'Remote code execution in Apache Log4j', severity: 'critical', risk_score: 1000, cvss_score: 10.0, epss_score: 0.944, kev: true, applications: 14, assets: 61, open_findings: 1284 },
        { id: 'CVE-2024-21626', title: 'Container breakout through a leaked file descriptor in runc', severity: 'high', risk_score: 520, cvss_score: 8.6, epss_score: 0.0004, kev: false, applications: 3, assets: 9, open_findings: 9 },
        { id: 'GHSA-7jwh-3vrq-q3m8', title: 'pgproto3 SQL Injection via Protocol Message Size Overflow', severity: 'medium', risk_score: 280, cvss_score: 6.5, kev: false, applications: 2, assets: 2, open_findings: 3 },
      ];
      const find = (url.searchParams.get('q') ?? '').toLowerCase();
      const items = many.filter((v) => `${v.id} ${v.title}`.toLowerCase().includes(find) && (url.searchParams.get('kev') !== 'true' || v.kev));
      return json(res, { items, total: items.length });
    }
    if (p === '/api/v1/vulnerabilities/matrix') {
      const allPoints = dataMode === 'empty' ? [] : [
        { vulnerability_id: 'CVE-2021-44228', title: 'Remote code execution in Apache Log4j', severity: 'critical', risk_score: 1000, cvss_score: 10.0, cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', epss_score: 0.944, epss_percentile: 0.999, kev: true, package: 'log4j-core', purl_base: 'pkg:maven/org.apache.logging.log4j/log4j-core', installed_version: '2.14.1', fixed_version: '2.17.1', latest_version: '2.24.0', outdated: 'minor', applications: 14, open_findings: 1284 },
        { vulnerability_id: 'CVE-2021-45046', title: 'Apache Log4j Thread Context Lookup Pattern vulnerable to RCE', severity: 'critical', risk_score: 940, cvss_score: 9.0, cvss_vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H', epss_score: 0.892, epss_percentile: 0.997, kev: true, package: 'log4j-core', purl_base: 'pkg:maven/org.apache.logging.log4j/log4j-core', installed_version: '2.14.1', fixed_version: '2.16.0', latest_version: '2.24.0', outdated: 'minor', applications: 14, open_findings: 412 },
        { vulnerability_id: 'CVE-2023-44270', title: 'Pillow uncontrolled resource consumption', severity: 'high', risk_score: 640, cvss_score: 7.5, cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', epss_score: 0.012, epss_percentile: 0.82, kev: false, package: 'Pillow', purl_base: 'pkg:pypi/pillow', installed_version: '9.3.0', fixed_version: '10.0.0', latest_version: '11.0.0', outdated: 'major', applications: 2, application_id: 'a0000001-0000-4000-8000-000000000001', application_name: 'Checkout', open_findings: 5 },
        { vulnerability_id: 'CVE-2023-50447', title: 'Pillow arbitrary code execution via ImageMath.eval', severity: 'high', risk_score: 680, cvss_score: 8.1, cvss_vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H', epss_score: 0.045, epss_percentile: 0.91, kev: false, package: 'Pillow', purl_base: 'pkg:pypi/pillow', installed_version: '9.3.0', fixed_version: '10.2.0', latest_version: '11.0.0', outdated: 'major', applications: 1, application_id: 'a0000001-0000-4000-8000-000000000001', application_name: 'Checkout', open_findings: 2 },
        { vulnerability_id: 'CVE-2024-21626', title: 'Container breakout through a leaked file descriptor in runc', severity: 'high', risk_score: 520, cvss_score: 8.6, cvss_vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H', epss_score: 0.0004, epss_percentile: 0.14, kev: false, package: 'runc', purl_base: 'pkg:golang/github.com/opencontainers/runc', installed_version: '1.1.9', fixed_version: '1.1.12', applications: 3, open_findings: 9 },
        { vulnerability_id: 'GHSA-7jwh-3vrq-q3m8', title: 'pgproto3 SQL Injection via Protocol Message Size Overflow', severity: 'medium', risk_score: 280, cvss_score: 6.5, kev: false, package: 'pgx', purl_base: 'pkg:golang/github.com/jackc/pgx', installed_version: 'v5.5.0', fixed_version: 'v5.5.4', applications: 2, open_findings: 3 },
      ];
      const find = (url.searchParams.get('q') ?? '').toLowerCase();
      const appFilter = url.searchParams.get('application_id') ?? '';
      const kevOnly = url.searchParams.get('kev') === 'true';
      const only = url.searchParams.getAll('package');
      const points = allPoints.filter((pt) =>
        (only.length === 0 || only.includes(pt.purl_base || pt.package)) &&
        (!find || `${pt.vulnerability_id} ${pt.title} ${pt.package} ${pt.purl_base}`.toLowerCase().includes(find)) &&
        (!kevOnly || pt.kev) &&
        (!appFilter || !pt.application_id || pt.application_id === appFilter),
      );
      const pkgMap = new Map();
      for (const pt of points) {
        const k = pt.purl_base || pt.package;
        if (!k) continue;
        const cur = pkgMap.get(k) ?? { key: k, name: pt.package, purl_base: pt.purl_base, latest_version: pt.latest_version, vulnerabilities: 0, open_findings: 0, kev: 0, max_cvss: undefined, max_epss: undefined, max_severity: pt.severity, versions: [] };
        cur.vulnerabilities += 1;
        cur.open_findings += pt.open_findings;
        if (pt.kev) cur.kev += 1;
        if (pt.cvss_score !== undefined && (cur.max_cvss === undefined || pt.cvss_score > cur.max_cvss)) cur.max_cvss = pt.cvss_score;
        if (pt.epss_score !== undefined && (cur.max_epss === undefined || pt.epss_score > cur.max_epss)) cur.max_epss = pt.epss_score;
        if (pt.installed_version && !cur.versions.includes(pt.installed_version)) cur.versions.push(pt.installed_version);
        pkgMap.set(k, cur);
      }
      const packages = [...pkgMap.values()].sort((a, b) => b.kev - a.kev || b.vulnerabilities - a.vulnerabilities);
      return json(res, {
        points,
        packages,
        total_points: points.length,
        total_packages: packages.length,
        unscored: points.filter((pt) => pt.epss_score === undefined || pt.cvss_score === undefined).length,
        without_epss: points.filter((pt) => pt.epss_score === undefined).length,
        without_cvss: points.filter((pt) => pt.cvss_score === undefined).length,
      });
    }
    if (p === '/api/v1/inventory/components') {
      return json(res, {
        components: [
          {
            name: 'axios',
            version: '0.21.1',
            purl: 'pkg:npm/axios@0.21.1',
            type: 'npm',
            track: 'main',
            license: 'MIT',
            direct: true,
            asset_id: 'asset-1',
            asset_name: 'github.com/acme/payments',
            application_name: 'Payments Service',
            vulnerabilities: 1,
          },
          {
            name: 'log4j-core',
            version: '2.14.1',
            purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
            type: 'maven',
            track: 'main',
            license: 'Apache-2.0',
            direct: true,
            asset_id: 'asset-2',
            asset_name: 'docker.io/acme/auth-service:latest',
            application_name: 'Auth Service',
            vulnerabilities: 2,
          },
          {
            name: 'golang.org/x/crypto',
            version: 'v0.17.0',
            purl: 'pkg:golang/golang.org/x/crypto@v0.17.0',
            type: 'golang',
            track: 'main',
            license: 'BSD-3-Clause',
            direct: false,
            asset_id: 'asset-3',
            asset_name: 'github.com/acme/backend',
            application_name: 'Core API',
            vulnerabilities: 0,
          },
        ],
        total: 3,
        truncated: false,
      });
    }
    if (p === '/api/v1/inventory/components/scan') {
      const purl = req.url.includes('purl=') ? new URL(req.url, 'http://localhost').searchParams.get('purl') : 'pkg:npm/axios@0.21.1';
      return json(res, {
        status: 'started',
        purl: purl,
        message: `On-demand vulnerability scan initiated for ${purl}`,
        scanned_at: new Date().toISOString(),
      }, 202);
    }
    const sbomsMatch = /^\/api\/v1\/applications\/([^/]+)\/sboms$/.exec(p);
    if (sbomsMatch) {
      const track = (url.searchParams.get('track') ?? '').trim();
      const items = SBOM_HISTORY.filter((s) => !track || s.track === track)
        .map(sbomSummary)
        .sort((x, y) => (x.created_at < y.created_at ? 1 : x.created_at > y.created_at ? -1 : 0));
      return json(res, { application: sbomsMatch[1], track, items, tracks: [...new Set(SBOM_HISTORY.map((s) => s.track))].sort(), truncated: false });
    }
    if (/^\/api\/v1\/applications\/[^/]+\/sboms\/diff$/.test(p)) {
      const from = url.searchParams.get('from') ?? '';
      const to = url.searchParams.get('to') ?? '';
      if (!from || !to) return problem(res, 400, 'validation', 'from and to are the ids of two SBOMs of this application');
      if (from === to) return problem(res, 400, 'validation', 'from and to are the same SBOM');
      const a = SBOM_HISTORY.find((s) => s.id === from);
      const b = SBOM_HISTORY.find((s) => s.id === to);
      if (!a || !b) return problem(res, 404, 'not-found', 'Both SBOMs must belong to this application');
      return json(res, sbomDiff(a, b));
    }
    if (/^\/api\/v1\/applications\/[^/]+\/components\/history$/.test(p)) {
      const base = (url.searchParams.get('purl_base') ?? '').trim();
      if (!base) return problem(res, 400, 'validation', 'purl_base is a package without its version, such as pkg:npm/lodash');
      return json(res, componentHistory(base, (url.searchParams.get('track') ?? '').trim()));
    }
    const appFreshMatch = /^\/api\/v1\/applications\/([^/]+)\/freshness$/.exec(p);
    if (appFreshMatch) {
      return json(res, {
        sbom: {
          at: new Date(Date.now() - 86_400_000).toISOString(),
          components: 6,
        },
        rescored_at: new Date(Date.now() - 3_600_000 * 3).toISOString(),
        analyzers: [
          {
            name: 'native-matcher',
            kind: 'sbom',
            scope: 'ecosystems: npm, pypi, go',
            state: 'completed',
            last_analysed_at: new Date(Date.now() - 3_600_000 * 4).toISOString(),
            findings: 5,
            created: 2,
            closed: 1,
          },
          {
            name: 'sonatype-oss-index',
            kind: 'external',
            scope: 'ecosystems: maven, npm',
            state: 'completed',
            last_analysed_at: new Date(Date.now() - 3_600_000 * 5).toISOString(),
            findings: 3,
            created: 1,
            closed: 0,
          },
        ],
        feeds: [
          {
            name: 'nvd',
            display_name: 'National Vulnerability Database (NVD)',
            status: 'success',
            last_sync: new Date(Date.now() - 3_600_000 * 2).toISOString(),
          },
          {
            name: 'epss',
            display_name: 'Exploit Prediction Scoring System (EPSS)',
            status: 'success',
            last_sync: new Date(Date.now() - 3_600_000 * 6).toISOString(),
          },
          {
            name: 'cisa-kev',
            display_name: 'CISA Known Exploited Vulnerabilities (KEV)',
            status: 'success',
            last_sync: new Date(Date.now() - 3_600_000 * 12).toISOString(),
          },
          {
            name: 'osv',
            display_name: 'OSV (Open Source Vulnerabilities)',
            status: 'success',
            last_sync: new Date(Date.now() - 3_600_000 * 4.5).toISOString(),
          },
        ],
      });
    }
    const appRefreshMatch = /^\/api\/v1\/applications\/([^/]+)\/refresh-vulnerabilities$/.exec(p);
    if (appRefreshMatch && req.method === 'POST') {
      return json(res, {
        analyzed: 1,
        started_at: new Date(Date.now() - 1000).toISOString(),
        completed_at: new Date().toISOString(),
      });
    }
    const appCompMatch = /^\/api\/v1\/applications\/([^/]+)\/components$/.exec(p);
    if (appCompMatch) {
      return json(res, {
        components: [
          {
            name: 'log4j-core',
            version: '2.14.1',
            purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
            type: 'maven',
            track: 'main',
            license: 'Apache-2.0',
            direct: true,
            asset_id: 'asset-2',
            asset_name: 'flare-reminders',
            application_name: 'Rampart Demo App',
            vulnerabilities: 2,
          },
          {
            name: 'axios',
            version: '0.21.1',
            purl: 'pkg:npm/axios@0.21.1',
            type: 'npm',
            track: 'main',
            license: 'MIT',
            direct: true,
            asset_id: 'asset-1',
            asset_name: 'default-repository',
            application_name: 'Rampart Demo App',
            vulnerabilities: 1,
          },
          {
            name: 'lodash',
            version: '4.17.21',
            purl: 'pkg:npm/lodash@4.17.21',
            type: 'npm',
            track: 'main',
            license: 'MIT',
            direct: true,
            asset_id: 'asset-3',
            asset_name: 'default-repository',
            application_name: 'Rampart Demo App',
            vulnerabilities: 0,
          },
          {
            name: 'readline',
            version: '8.1',
            purl: 'pkg:deb/debian/readline@8.1',
            type: 'deb',
            track: 'main',
            license: 'GPL-3.0-or-later',
            direct: false,
            asset_id: 'asset-1',
            asset_name: 'default-repository',
            application_name: 'Rampart Demo App',
            vulnerabilities: 0,
          },
          {
            name: 'curl',
            version: '7.88.1',
            purl: 'pkg:deb/debian/curl@7.88.1',
            type: 'deb',
            track: 'main',
            license: 'curl',
            direct: true,
            asset_id: 'asset-1',
            asset_name: 'default-repository',
            application_name: 'Rampart Demo App',
            vulnerabilities: 0,
          },
        ],
        total: 5,
      });
    }
    const vm = /^\/api\/v1\/vulnerabilities\/([^/]+)(\/(impact|refresh))?$/.exec(p);
    if (vm) {
      const vid = decodeURIComponent(vm[1]);
      const action = vm[3];
      if (action === 'refresh') {
        if (vid.includes('FAIL') || url.searchParams.get('fail') === 'true') {
          return problem(res, 502, 'Upstream sync failed', 'National Vulnerability Database (NIST NVD) returned HTTP 429 Too Many Requests (rate limit exceeded). Background sweeper will retry with backoff.');
        }
        return json(res, {
          id: vid,
          refreshed: true,
          scoring_status: vid.includes('UNSCORED') ? 'awaiting_analysis' : 'scored',
          updated_at: new Date().toISOString(),
        });
      }
      if (action === 'impact') {
        return json(res, {
          id: vid,
          findings: 1,
          open: 1,
          applications: [
            {
              id: 'app-payments',
              slug: 'payments-service',
              name: 'Payments Service',
              findings: 1,
              open: 1,
              max_severity: 'high',
              max_risk_score: 850,
              asset_ids: ['asset-1'],
            },
          ],
          packages: ALL.filter((r) => r.finding.vulnerability_id === vid && r.package).map((r) => ({
            name: r.finding.location.package.component_name, purl_base: r.finding.location.package.purl_base,
            installed_version: r.finding.location.package.installed_version, fixed_version: r.finding.location.package.fixed_version, open: 1, ...r.package,
          })).concat(vid === 'CVE-2021-44228' ? [{ name: 'log4j-core', purl_base: 'pkg:maven/org.apache.logging.log4j/log4j-core', installed_version: '2.14.1', fixed_version: '2.17.1', open: 1 }] : []),
        });
      }
      return json(res, {
        id: vid,
        known: true,
        record: {
          id: vid,
          summary: `Advisory Report for ${vid}`,
          description: `### Impact\n\nA vulnerability in Multer versions < 2.1.0 allows an attacker to trigger a Denial of Service (DoS) by dropping connection during file upload, potentially causing resource exhaustion.\n\n### Patches\n\nUsers should upgrade to \`2.1.0\` immediately.\n\n### Workarounds\n\nNone identified. Apply rate limiting at the reverse proxy layer.\n\n### References\n\n- https://github.com/expressjs/multer/security/advisories/GHSA-v52c-386h-88mc\n- https://nvd.nist.gov/vuln/detail/${encodeURIComponent(vid)}`,
          epss_score: 0.952,
          cvss_score: vid.includes('UNSCORED') || vid.includes('FAIL') ? undefined : vid.startsWith('GHSA-') ? 8.5 : 7.5,
          cvss_vector: vid.includes('UNSCORED') || vid.includes('FAIL') ? undefined
            // Version 4 as NVD writes it, with everything that is not defined.
            : vid.startsWith('GHSA-') ? 'CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X'
              : 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
          scoring_status: vid.includes('UNSCORED') || vid.includes('FAIL') ? 'awaiting_analysis' : 'scored',
          nvd_status: vid.includes('UNSCORED') || vid.includes('FAIL') ? 'Awaiting Analysis' : 'Analyzed',
          sync_status: vid.includes('FAIL') ? 'failed' : 'success',
          sync_error: vid.includes('FAIL') ? 'National Vulnerability Database (NIST NVD) returned HTTP 429 Too Many Requests (rate limit exceeded)' : undefined,
          cwes: [401, 772],
          aliases: ['GHSA-v52c-386h-88mc'],
          published: '2026-02-27T00:00:00Z',
          modified: '2026-07-15T00:00:00Z',
          updated_at: new Date(Date.now() - 15 * 60000).toISOString(),
          links: [
            `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(vid)}`,
            'https://github.com/expressjs/multer/security/advisories/GHSA-v52c-386h-88mc',
            'https://osv.dev/vulnerability/GHSA-v52c-386h-88mc',
          ],
        },
        links: [`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(vid)}`],
      });
    }
    const occMatch = p.match(/^\/api\/v1\/findings\/([^/]+)\/occurrences$/);
    if (occMatch) {
      const fid = occMatch[1];
      const row = ALL.find((r) => r.finding.id === fid) ?? ALL[0];
      const family = row?.finding?.rule_scanner_family || 'gitleaks';

      const occs = [
        {
          id: `occ-${fid}-1`,
          scanner_name: family,
          scanner_version: '8.18.2',
          tool_severity: row?.finding?.tool_severity || 'high',
          tool_record_id: `rule-${family}:rec-4f918e`,
          first_seen: new Date(Date.now() - 7 * 86400000).toISOString(),
          last_seen: new Date(Date.now() - 3600000).toISOString(),
          normalized: family === 'gitleaks' ? {
            commit: '4f918e38a2b5c719e8a931405b63201460e1d892',
            author: 'Sara Ahmed',
            email: 'sara.ahmed@acme.example',
            date: '2026-11-18T14:22:10Z',
            entropy: 4.821,
            fingerprint: 'gl-secret-fingerprint-a8f192b0',
            message: 'feat: add internal payment signing client configuration',
            rule_id: 'generic-api-key',
            tags: ['key', 'secret', 'confidential']
          } : {
            package_name: 'express-fileupload',
            installed_version: '1.4.0',
            fixed_version: '1.4.1',
            purl: 'pkg:npm/express-fileupload@1.4.0',
            primary_url: 'https://nvd.nist.gov/vuln/detail/CVE-2023-44487',
            ecosystem: 'npm'
          },
          raw: {
            Description: 'Generic API Key credential leak in repository',
            RuleID: 'generic-api-key',
            File: 'services/auth/client.go',
            StartLine: 42,
            EndLine: 42,
            Commit: '4f918e38a2b5c719e8a931405b63201460e1d892',
            Author: 'Sara Ahmed',
            Email: 'sara.ahmed@acme.example',
            Date: '2026-11-18T14:22:10Z',
            Secret: '[redacted]',
            Entropy: 4.821
          }
        },
        {
          id: `occ-${fid}-2`,
          scanner_name: 'trivy',
          scanner_version: '0.58.0',
          tool_severity: 'critical',
          tool_record_id: 'trivy:vuln:CVE-2023-44487',
          first_seen: new Date(Date.now() - 5 * 86400000).toISOString(),
          last_seen: new Date(Date.now() - 7200000).toISOString(),
          normalized: {
            target: 'package-lock.json',
            class: 'lang-pkgs',
            type: 'npm',
            installed_version: '1.4.0',
            fixed_version: '1.4.1',
            primary_url: 'https://avd.aquasec.com/nvd/cve-2023-44487',
            cwe_ids: ['CWE-400', 'CWE-770']
          },
          raw: {
            VulnerabilityID: 'CVE-2023-44487',
            PkgName: 'express-fileupload',
            InstalledVersion: '1.4.0',
            FixedVersion: '1.4.1',
            Severity: 'CRITICAL',
            PrimaryURL: 'https://avd.aquasec.com/nvd/cve-2023-44487'
          }
        }
      ];
      return json(res, occs);
    }
    if (p === '/api/v1/findings') {
      if (scenario === 'error') return problem(res, 500, 'Failed to list findings', 'The database did not answer within 5 s.');
      if (dataMode === 'empty') return json(res, { items: null, total: 0 });
      const q = url.searchParams.get('q') ?? '';
      const sort = url.searchParams.get('sort') || '-score';
      const limit = Math.min(200, Number(url.searchParams.get('limit')) || 50);
      const offset = Number(url.searchParams.get('cursor') || 0) || 0;
      let rows = filter(q).slice();
      if (sort === 'score') rows.reverse();
      const page = rows.slice(offset, offset + limit);
      return json(res, { items: page, total: rows.length, next_cursor: offset + limit < rows.length ? String(offset + limit) : '' });
    }
  }
  problem(res, 404, 'Not found', `No route for ${req.method} ${p}.`);
});

server.listen(PORT, '127.0.0.1', () => console.log(`rampart mock on http://127.0.0.1:${PORT} scenario=${scenario}`));

/** The counts of each day (W8), the newest first. The first ten days are from before the direct, vulnerable and licence counts. */
function snapshots(params) {
  const app = params.get('application_id');
  const row = APP_ROWS.find((a) => a.id === app);
  const score = row ? 1000 - openLoss(row) : 759;
  const days = Math.min(60, Number(params.get('limit')) || 90);
  return Array.from({ length: days }, (_, back) => {
    const i = 59 - back;
    const counted = i >= 10;
    return {
      id: `snap-${app ?? 'tenant'}-${i}`, ...(app ? { application_id: app } : {}), snapshot_date: new Date(Date.now() - back * 86_400_000).toISOString().slice(0, 10),
      critical: 2, high: 6, medium: 11, low: 4, info: 0, posture_score: score - 59 + i, components_total: 310 + Math.floor(i / 6) * 4,
      components_outdated: 64 - Math.floor(i / 9) * 5, components_direct: counted ? 38 + Math.floor(i / 20) : null,
      components_vulnerable: counted ? 21 - Math.floor(i / 12) * 3 + (i > 45 && i < 50 ? 6 : 0) : null,
      license_groups: counted ? { permissive: 280 + Math.floor(i / 6) * 4, 'weak-copyleft': 12, 'strong-copyleft': i > 40 ? 3 : 1, 'network-copyleft': 0 } : null,
      created_at: new Date(Date.now() - back * 86_400_000).toISOString(),
    };
  });
}

/** The days of the charts. It ends at what is open in the demo: 3, 10, 11 and 7 for the tenant, 3, 6, 4 and 2 for Checkout. */
function history(params, app) {
  const n = Math.min(180, Math.max(7, Number(params.get('days')) || 90));
  const [c, h, m, l] = app ? [3, 6, 4, 2] : [3, 10, 11, 7];
  const points = Array.from({ length: n }, (_, i) => {
    const t = i / (n - 1);
    const left = 1 - t;
    return {
      day: new Date(Date.now() - (n - 1 - i) * 86_400_000).toISOString().slice(0, 10),
      critical: Math.round(c - 2 * left + 6 * Math.exp(-((t - 0.35) ** 2) / 0.02)),
      high: Math.round(h - 4 * left + 2 * Math.sin(i / 4) * left),
      medium: Math.round(m + 7 * left + 2 * Math.sin(i / 7) * left),
      low: Math.round(l + 2 * left + 2 * Math.sin(i / 9) * left),
      new: Math.max(0, Math.round(1 + 1.4 * Math.sin(i / 3) + (i % 11 === 0 ? 4 : 0))),
      fixed: Math.max(0, Math.round(1 + 1.3 * Math.cos(i / 4) + (i % 13 === 0 ? 4 : 0))),
    };
  });
  return app
    ? { days: n, points, aging: { under_30: 7, d30_90: 4, d90_180: 3, over_180: 1 }, due: { overdue: 4, in_7_days: 3, in_30_days: 5, later: 2, paused: 0, none: 1 } }
    : { days: n, points, aging: { under_30: 14, d30_90: 9, d90_180: 5, over_180: 3 }, due: { overdue: 5, in_7_days: 6, in_30_days: 11, later: 6, paused: 1, none: 2 } };
}

/** What the open findings of an application of two assets take off its posture score, as the server counts it. */
function openLoss(a) {
  return Math.min(750, Math.floor((a.open.critical * 250 + a.open.high * 100 + a.open.medium * 30 + a.open.low * 5) / 2));
}
