import { render } from '@testing-library/react';
import { createMemoryHistory } from '@tanstack/react-router';
import { vi } from 'vitest';
import { App, makeQueryClient } from '@/app/App';
import type { AccessTokens, SignIns, Ownership, TeamCount, TenantCharts, CatalogInfo, Codeowners, Assistants, AutomationMatch, AutomationPolicyItem, DedupPolicies, Reports, ClusterSourceItem, ReportIngestItem, RunningImages, ExceptionItem, TenantLimits, TenantRetention, HierarchyUnit, AnalyzerEvent, AnalyzerItem, AnalyzerTestResult, CorrelatedRef, FindingGroup, AskedTickets, LinkedTicket, GroupApplication, HeldClose, ParserDescriptor, Reporter, Role, IdentityProviderSummary, Person, RoleItem, VulnerabilityMatrix, VulnerabilitySummary, SavedView, FindingTickets, TicketSummary, MappingKind, PageContent, PageResult, TestTicket, TicketPreview, TrackerChoice, TrackerScreen, TrackerState, TrackerSuggestion, VEXImportReport } from '@/api/types';
import builtinRoles from './roles.json';

/** What a role allows, from the server's own list (a test in internal/query keeps roles.json equal to it). */
function permissionsOf(role: string, sc: { customRoles?: RoleItem[] | 'error' }): string[] {
  const all: { role: string; permissions: string[] }[] = [...builtinRoles.items, ...(Array.isArray(sc.customRoles) ? sc.customRoles : [])];
  return all.find((r) => r.role === role)?.permissions ?? [];
}

export const SESSION = {
  user: { id: 'u1', email: 'sara@acme.example', name: 'Sara Ahmed' },
  tenant: { id: 't1', slug: 'acme', name: 'Acme' },
  csrfToken: 'csrf-1',
  expiresAt: '2030-01-01T00:00:00Z',
};
export const CONFIG = {
  product: 'Rampart', version: '0.1.0', features: [],
  login: { methods: [{ id: 'default', name: 'Default SSO', type: 'oidc' }] },
  locale: { default: 'en' }, supportUrl: '',
};

export function finding(i: number, band: 'critical' | 'high' | 'medium' | 'low' | 'info' = 'high') {
  const base = { critical: 600, high: 400, medium: 200, low: 80, info: 10 }[band];
  return {
    finding: {
      id: `f-${i}`, application_id: 'b7e1c9a2-0000', title: `Finding ${i}`, severity: band, risk_score: base + 100,
      state: 'open', version: 3, first_seen: '2026-10-01T00:00:00Z', rule_scanner_family: 'semgrep', rule_id: 'r1',
      vulnerability_id: null as string | null,
      location: { file_path: 'src/a.go', start_line: i },
    },
    risk: { base_severity: band, base_points: base, factors: [{ name: 'KEV', points: 100, reason: 'Known exploited' }], total_score: base + 100, band },
    sla_due_date: '2026-12-01T00:00:00Z',
  };
}

export interface Scenario {
  /** What POST /auth/logout answers: 200 with this redirectTo, instead of 204. */
  logoutRedirect?: string;
  /** The occurrences GET /findings/{id} returns (the package a scanner named), and the vulnerability record and impact. */
  occurrences?: unknown[];
  /** The compliance controls GET /findings/{id} says the finding counts against. */
  findingControls?: unknown[];
  vuln?: { record?: unknown; impact?: unknown; error?: boolean; /** What POST …/refresh answers when it is not 200. */ refresh?: { status: number; detail: string } };
  /** What POST /uploads/direct answers: 201 with these fields added, or 404 application-not-found. */
  upload?: Record<string, unknown> | 404;
  /** GET /integration-packages with null lists, as an old server wrote them. */
  packagesNull?: boolean;
  /** GET /connectors and GET /integration-packages instead of the defaults; 'error' answers 500. */
  connectors?: Record<string, unknown>[] | 'error';
  packages?: Record<string, unknown>[] | 'error';
  feeds?: unknown | 'error';
  /** GET /applications/{id}/changes; `error` answers 500. The query (from, to) of each call is in the calls. */
  appChanges?: unknown | 'error';
  /** GET /applications/{id}/compliance. */
  appCompliance?: unknown | 'error';
  /** GET /inventory and /inventory/components. error answers 500 (a missing endpoint is a 404 in production). */
  inventory?: { assets?: unknown[]; components?: unknown[]; total?: number; truncated?: boolean; error?: boolean };
  /** GET /license-groups items (default: none installed); 'error' answers 500. */
  licenseGroups?: Record<string, unknown>[] | 'error';
  /** GET /licenses items (default: the feed has not run); 'error' answers 500. */
  spdxLicenses?: Record<string, unknown>[] | 'error';
  loggedIn?: boolean;
  /** Sign-in methods ui-config reports (default: one OIDC provider). */
  methods?: { id: string; name: string; type: string }[];
  /** The same for one tenant: what ui-config?tenant=<slug> reports. */
  tenantMethods?: Record<string, { id: string; name: string; type: string }[]>;
  /** What POST /auth/local/login answers: 204 on success, or a problem status. */
  local?: 204 | 401 | 403 | 429;
  findings?: ReturnType<typeof finding>[] | 'error';
  /** How many open findings are the caller's, and how many of them are late (the counts of the overview). */
  mine?: { open: number; late: number; more?: boolean } | 'error';
  /** Pages of runs for GET /api/v1/runs; each call returns the next page. 'error' answers 500. */
  runs?: ReturnType<typeof run>[][] | 'error';
  /** The signed-in role (default triager). */
  role?: Role;
  /** What POST /api/v1/findings/bulk answers (default: one changed, one refused). */
  bulk?: { matched: number; updated: number; unchanged: number; failed: { id: string; error: string }[] | null };
  /** The saved views GET /api/v1/views returns. */
  views?: SavedView[];
  /** What POST /api/v1/vex answers, as a preview and for real, or the problem of each. */
  vex?: { preview: Partial<VEXImportReport> | { status: number; detail: string }; applied?: Partial<VEXImportReport> | { status: number; detail: string } };
  /** What PATCH /api/v1/findings/{id} answers: 200 (default), or a problem status. */
  patch?: 200 | 400 | 409;
  /** The members a successful PATCH says its note mentioned and notified (D188). */
  patchMentioned?: string[];
  /** What GET /api/v1/findings/{id} answers for the Reported by section. */
  sources?: { reported_by?: Reporter[]; also_reported_by?: CorrelatedRef[] } | 'error';
  /** Pages of GET /api/v1/audit; each call returns the next page. 'error' answers 500. */
  audit?: { items: Record<string, unknown>[]; next_cursor?: string }[] | 'error';
  groups?: FindingGroup[] | 'error';
  /** GET /groups?finding= (default: the finding is in none). */
  groupsOfFinding?: FindingGroup[];
  /** PATCH /groups/{id} answers 400 with this title. */
  groupRefusal?: string;
  groupApps?: GroupApplication[];
  groupFindings?: Record<string, string[]>;
  /** The frameworks and the status of each control (by framework id). 'error' answers 500 on status. */
  taxonomies?: { id: string; name: string; version: string; origin?: string; error?: string }[];
  taxonomyHistory?: string[];
  taxonomyStatus?: Record<string, { status: Record<string, unknown>[] }> | 'error' | { refused: string };
  /** GET /api/v1/me/access: roles on single applications (default none); a custom one is looked up in customRoles. */
  access?: Record<string, string>;
  /** Permissions a custom role on the whole tenant adds to the role. */
  tenantPermissions?: string[];
  accessFails?: boolean;
  /** The CustomRoles GET /api/v1/roles lists after the built-in ones. */
  customRoles?: RoleItem[] | 'error';
  /** GET /api/v1/people: one page after the other, whatever the search. */
  people?: { items: Person[]; total: number; next_cursor?: string }[] | 'error';
  /** Pages of GET /vulnerabilities, or a function of the query. */
  vulnerabilityList?: ((params: URLSearchParams) => { items: VulnerabilitySummary[]; total: number; next_cursor?: string }) | 'error';
  /** GET /vulnerabilities/matrix. */
  vulnerabilityMatrix?: VulnerabilityMatrix | ((params: URLSearchParams) => VulnerabilityMatrix) | 'error';
  /** GET /api/v1/assistants; a DELETE takes the assistant off the list. */
  assistants?: Assistants | 'error';
  /** GET /api/v1/sessions and /api/v1/tokens; a DELETE takes one off its list. */
  sessions?: SignIns | 'error';
  tokens?: AccessTokens | 'error';
  /** The hierarchy nodes the caller holds a role on, and the nodes GET /api/v1/hierarchy lists. */
  hierarchyAccess?: Record<string, string>;
  hierarchy?: ({ path: string; name: string } & Partial<HierarchyUnit>)[] | 'error';
  /** The access bindings GET /api/v1/access-bindings returns; POST and DELETE are recorded in the calls. */
  bindings?: Record<string, unknown>[] | 'error';
  /** GET /api/v1/notifications; POSTs to /read are recorded in the calls. */
  notifications?: { items: { id: string; kind: string; title: string; body?: string; link?: string; created_at: string; unread: boolean }[]; unread: number } | 'error';
  /** The timeline GET /api/v1/findings/{id}/events returns. */
  /** GET /api/v1/applications, and the page of each (by id). */
  apps?: ReturnType<typeof app>[] | 'error';
  appPages?: Record<string, ReturnType<typeof appPage>>;
  overview?: ReturnType<typeof overviewData> | 'error';
  charts?: TenantCharts | 'error'; // GET /api/v1/dashboards/charts
  /** Risk acceptances GET /api/v1/risk-acceptances returns (filtered by ?status=). */
  acceptances?: ReturnType<typeof acceptance>[];
  heldCloses?: HeldClose[];
  /** What POST /api/v1/risk-acceptances answers: approved at once (default), pending, or a 400. */
  accept?: 'approved' | 'pending' | 400;
  /** Proof files GET .../proofs returns; what POST .../proofs answers (201 by default, or 422). */
  proofs?: { id: string; name: string; content_type: string; size_bytes: number; uploaded_by: string; uploaded_at: string }[];
  proofUpload?: 201 | 422;
  /** What POST .../approve|reject|revoke answers: 200 (default) or 400. */
  decide?: 200 | 400;
  events?: { id: string; at: string; actor: string; type: string; from?: unknown; to?: unknown; note?: string }[];
  parsers?: ParserDescriptor[] | 'error';
  scoring?: unknown;
  /** GET /api/v1/analyzers; `error` answers 500. */
  analyzers?: AnalyzerItem[] | 'error';
  /** The history GET /api/v1/analyzers/events returns, by `kind/scope/namespace/name`. A test adds its own event to it. */
  analyzerEvents?: Record<string, AnalyzerEvent[]>;
  /** What POST /api/v1/analyzers/test answers: this result (default: it worked), 403 for a non-administrator, or 500. */
  analyzerTest?: AnalyzerTestResult | 403 | 500;
  /** What POST /api/v1/analyzers/analyze answers: this many queued (default 3), 409 when analysis is switched off, or 500. */
  analyzerAnalyze?: number | 409 | 500;
  /** Outbox items returned by GET /api/v1/tickets (default: one reserved item). */
  tickets?: TicketSummary[];
  /** GET /api/v1/findings/{id}/tickets (default: the finding has none). */
  findingTickets?: FindingTickets | 'error';
  /** What POST /api/v1/tickets answers (default: every finding gets one). A finding that asked waits for its ticket from then on. */
  askTickets?: Partial<AskedTickets> | { status: number; title: string };
  /** What the calls that link, unlink, comment on or assign a ticket answer (D292; default: it is done). A finding gets the ticket that was linked. */
  ticketHand?: Partial<LinkedTicket> & { status?: number; name?: string };
  ticketOutbox?: Array<{ finding_id: string; finding_title?: string; severity?: string; status: string; attempts: number; next_attempt_at: string; last_error?: string; updated_at: string }>;
  /** TicketTracker bindings returned by GET /api/v1/ticket-trackers. */
  ticketTrackers?: Array<{ id: string; namespace?: string; name: string; enabled: boolean; spec: { trackerRef: { scope?: string; namespace?: string; name: string }; defaultProject?: string; ticketing?: { onCritical?: boolean; minBand?: string; maxPerHour?: number } }; status?: { conditions?: Array<{ type: string; status: string; reason?: string; message?: string }>; webhookURL?: string } }>;
  /** How the trackers do, in the same answer. The server forgets a trouble or held tickets once somebody acts on them. */
  trackerStates?: TrackerState[];
  /** What the two POST routes about trackers answer: 403 or 500 fail them. */
  trackerDecision?: 403 | 500;
  /** The screen of a tracker (D282). A saved choice changes the rows, as on the server. `fail` answers one of the calls with 502. */
  trackerScreen?: {
    screen: TrackerScreen;
    suggestions?: Record<string, Partial<TrackerSuggestion>>;
    choices?: (search: string) => { choices: TrackerChoice[]; more: boolean };
    preview?: TicketPreview;
    testTicket?: TestTicket;
    page?: PageContent;
    acted?: PageResult;
    fail?: 'screen' | 'lookup' | 'suggestions' | 'mappings' | 'preview' | 'test-ticket' | 'page' | 'action';
  };
  registries?: Array<{ origin: 'cluster' | 'tenant'; namespace?: string; name: string; spec: { enabled?: boolean; ecosystem: string; url?: string; cacheValidity?: string; rateLimitPerMinute?: number }; error?: string }>;
  automationPolicies?: AutomationPolicyItem[];
  dedup?: Partial<DedupPolicies> | 'error';
  reports?: Partial<Reports> | 'error';
  exceptions?: ExceptionItem[];
  reportIngests?: ReportIngestItem[];
  reportIngestsFail?: boolean;
  clusterSources?: ClusterSourceItem[];
  clusterSourcesFail?: boolean;
  running?: Partial<RunningImages> | 'error'; // GET /api/v1/applications/{id}/running and /api/v1/findings/{id}/running (D238)
  exceptionsFail?: boolean;
  limits?: TenantLimits | 'error';
  retention?: TenantRetention | 'error';
  /** The pages of matches by the ref of the policy. */
  automationMatches?: Record<string, AutomationMatch[][]>;
  automationMatchesFail?: boolean;
  componentPolicies?: Array<{ origin: 'cluster' | 'tenant'; namespace?: string; name: string; spec: { enabled?: boolean; mode?: 'enforce' | 'audit'; description?: string; category?: 'license' | 'supply_chain'; severity?: string; title?: string; condition: string }; error?: string }>;
  snapshots?: Array<{ id: string; snapshot_date: string; critical: number; high: number; medium: number; low: number; info: number; posture_score: number; components_total: number; components_outdated: number; components_direct?: number | null; components_vulnerable?: number | null; license_groups?: Record<string, number> | null; created_at: string }>;
  applicationSnapshots?: Scenario['snapshots']; // GET /api/v1/snapshots?application_id=
  coverage?: Array<{ application_id: string; slug: string; name: string; team?: string; on_call?: string; covered_categories: string[]; missing_categories: string[] }>;
  coverageStatus?: number; // an error status for /api/v1/coverage (501: the store cannot read it)
  codeowners?: Partial<Codeowners> | 'error'; // GET /api/v1/applications/{id}/codeowners (D186)
  ownership?: Partial<Ownership> | 'error'; // GET and PATCH /api/v1/applications/{id}/ownership (D264)
  teams?: TeamCount[]; // GET /api/v1/teams
  catalogInfo?: Partial<CatalogInfo> | 'error'; // GET /api/v1/applications/{id}/catalog-info (D193)
  releases?: { patterns: string[]; releases: unknown[] } | 'error'; // GET /api/v1/applications/{id}/releases (D173)
  provenance?: { items: unknown[]; configured: boolean; issuers: string[] }; // GET /api/v1/applications/{id}/provenance (D194)
  identityProviders?: IdentityProviderSummary[];
}

export const analyzerKey = (a: Pick<AnalyzerItem, 'kind' | 'scope' | 'namespace' | 'name'>) => [a.kind, a.scope, a.namespace ?? '', a.name].join('/');

export function analyzer(over: Partial<AnalyzerItem> = {}): AnalyzerItem {
  return {
    kind: 'external', scope: 'cluster', name: 'sonatype-oss-index', enabled: true, ready: true,
    protocol: 'grpc', target: 'sonatype-analyzer.rampart-system.svc:9090', timeout_seconds: 60, secure: false,
    updated_at: '2026-11-10T10:00:00Z', ...over,
  };
}

export function matcher(over: Partial<AnalyzerItem> = {}): AnalyzerItem {
  return {
    kind: 'sbom', scope: 'cluster', name: 'default', enabled: true, ready: true, engine: 'hybrid', min_confidence: 0.5,
    sources: { osv: true, ghsa: true, nvd: false }, schedule: '0 3 * * *', updated_at: '2026-11-10T10:00:00Z', ...over,
  };
}

export function analyzerEvent(i: number, over: Partial<AnalyzerEvent> = {}): AnalyzerEvent {
  return {
    id: `ev-${i}`, event: 'test', outcome: 'succeeded', message: 'Serving: sonatype-oss-index 0.1.0, 9 package types',
    duration_ms: 12, actor: 'user:ada', created_at: '2026-11-11T10:00:00Z', ...over,
  };
}

export function heldClose(i: number, over: Partial<HeldClose> = {}): HeldClose {
  return {
    id: `hc-${i}`,
    ingest_run_id: `run-${i}-00000000`,
    scope: { tenant_id: 't-1', scan_source_id: 'src-1', scanner_family: 'trivy', asset_id: 'a-1', track: 'main' },
    finding_ids: [`f-${i}-1`, `f-${i}-2`, `f-${i}-3`],
    created_at: '2026-11-13T10:00:00Z',
    ...over,
  };
}

export function app(i: number, over: Record<string, unknown> = {}) {
  return {
    id: `app-${i}`, slug: `app-${i}`, name: `Application ${i}`, business_criticality: 'high', internet_facing: false,
    open: { critical: 2, high: 5, medium: 0, low: 1 }, risk_score: 870, exposure_count: 7, sla_breached: 1, last_scan: '2026-11-11T10:00:00Z', ...over,
  };
}

export function appPage(i: number, over: Record<string, unknown> = {}) {
  return {
    ...app(i), posture_score: 250, posture_loss: { open_findings: 750, deadlines: 0, not_scanned: 0 }, sla: { within: 3, late: 1, breached: 1, adherence: 0.6 }, mttr: [{ band: 'high', days: 6.5, fixed: 4 }],
    coverage: [{ asset_id: 'as-1', asset: 'github.com/acme/shop', scanner: 'semgrep', last_scan: '2026-11-11T10:00:00Z' }],
    top_findings: [{ id: 'f-1', title: 'SQL injection in order search', band: 'critical', risk_score: 870, state: 'open', sla_due_date: '2026-11-20T00:00:00Z' }],
    ...over,
  };
}

export function tenantCharts(days = 90, over: Partial<TenantCharts> = {}): TenantCharts {
  return {
    days,
    points: Array.from({ length: days }, (_, i) => ({ day: new Date(Date.UTC(2026, 10, 14 - days + 1 + i)).toISOString().slice(0, 10), critical: 2, high: 5, medium: 9, low: i === 0 ? 1 : 4, new: 1, fixed: i % 2 })),
    aging: { under_30: 11, d30_90: 6, d90_180: 2, over_180: 1 },
    due: { overdue: 14, in_7_days: 2, in_30_days: 3, later: 0, paused: 1, none: 0 },
    mttr: [{ band: 'high', days: 8.25, fixed: 6 }],
    late_applications: [{ id: 'app-1', slug: 'app-1', name: 'Application 1', late: 13, open: 15 }, { id: 'app-2', slug: 'app-2', name: 'Application 2', late: 1, open: 5 }],
    late_teams: [{ name: 'payments', late: 13, open: 15 }, { name: '', late: 1, open: 5 }],
    ...over,
  };
}

export function overviewData(over: Record<string, unknown> = {}) {
  return {
    changes: { since: '2026-11-11T10:00:00Z', new: 12, reopened: 3, fixed: 7 },
    open: { critical: 2, high: 5, medium: 9, low: 4 },
    overdue: [{ id: 'f-9', title: 'Hard-coded JWT signing secret', band: 'critical', due: '2026-11-05T00:00:00Z', app_slug: 'app-1', app_name: 'Application 1' }],
    overdue_total: 14,
    posture_score: 620,
    posture_loss: { open_findings: 303, deadlines: 37, not_scanned: 40 },
    sla: { within: 30, late: 5, breached: 5, adherence: 0.75 },
    top_apps: [app(1), app(2, { risk_score: 400, open: { critical: 0, high: 1, medium: 0, low: 0 } })],
    coverage_gaps: [app(3, { last_scan: undefined })],
    ...over,
  };
}

export function findingGroup(i: number, over: Partial<FindingGroup> = {}): FindingGroup {
  return {
    id: `grp-${i}`,
    tenant_id: 't1',
    name: `Remediation Sprint ${i}`,
    description: `Track critical findings for sprint ${i}`,
    owner: 'sara@acme.example',
    member_count: 3,
    created_at: '2026-11-10T10:00:00Z',
    updated_at: '2026-11-10T10:00:00Z',
    ...over,
  };
}

export function acceptance(i: number, over: Record<string, unknown> = {}) {
  return {
    id: `acc-${i}`, status: 'pending', justification: `The service ${i} is internal and behind the VPN`, owner: 'user:sara@acme.example', requester: 'user:sara@acme.example',
    expires_at: '2027-01-15T23:59:59Z', on_expiry: 'reactivate', created_at: '2026-11-10T10:00:00Z', finding_ids: ['f-1'], ...over,
  };
}

export function run(i: number, over: Record<string, unknown> = {}) {
  return {
    id: `0000000${i}-aaaa-bbbb-cccc-000000000000`, status: 'completed', created_at: '2026-11-10T10:00:00Z', scanner_family: 'sarif', format: 'sarif', track: 'main',
    stats: { parsed: 10, created: 4, updated: 1, untouched: 5, reactivated: 0, closed: 2, record_errors: 0, weak_fingerprints: 0 },
    context: { repository: 'github.com/acme/shop', branch: 'main', commit: 'abcdef1234567' }, scanners: ['semgrep'], ephemeral: false, ...over,
  };
}
export type Calls = { method: string; url: string; headers: Record<string, string>; body?: string; form?: Record<string, string>; file?: Blob }[];

export function mockFetch(sc: Scenario): Calls {
  const calls: Calls = [];
  let auditCalls = 0;
  const analyzerHistory: Record<string, AnalyzerEvent[]> = { ...(sc.analyzerEvents ?? {}) };
  const json = (body: unknown, status = 200) =>
    new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { 'Content-Type': status >= 400 ? 'application/problem+json' : 'application/json' } });
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const path = url.split('?')[0]!;
    calls.push({ method: init?.method ?? 'GET', url, headers: (init?.headers ?? {}) as Record<string, string>, body: typeof init?.body === 'string' ? init.body : undefined, file: init?.body instanceof Blob ? init.body : undefined, form: init?.body instanceof FormData ? Object.fromEntries([...init.body.entries()].filter(([, v]) => typeof v === 'string') as [string, string][]) : undefined });
    if (path === '/api/v1/ui-config') {
      const own = sc.tenantMethods?.[new URL(url, 'http://x').searchParams.get('tenant') ?? ''];
      return json({ ...CONFIG, login: { methods: own ?? sc.methods ?? CONFIG.login.methods } });
    }
    if (path === '/auth/local/login') {
      const st = sc.local ?? 204;
      return st === 204 ? json(null, 204) : json({ type: 'u', title: 'x', status: st, detail: st === 429 ? 'Try again in 15 minutes.' : undefined, request_id: 'req_local' }, st);
    }
    if (path === '/auth/session') return sc.loggedIn ? json(SESSION) : json({ type: 'u', title: 'Authentication required', status: 401 }, 401);
    if (path === '/auth/logout' && sc.logoutRedirect !== undefined) return json({ redirectTo: sc.logoutRedirect });
    if (path === '/auth/tenant' || path === '/auth/logout') return json(null, 204);
    if (path === '/api/v1/me/permissions') return json({ role: sc.role ?? 'triager', scopes: ['tenant'], permissions: permissionsOf(sc.role ?? 'triager', sc) });
    if (path === '/api/v1/me/tenants') return json([{ id: 't1', slug: 'acme', name: 'Acme' }, { id: 't2', slug: 'globex', name: 'Globex' }]);
    if (/^\/api\/v1\/findings\/[^/]+$/.test(path) && (init?.method ?? 'GET') === 'GET') {
      if (sc.sources === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      const one = Array.isArray(sc.findings) ? sc.findings.find((r) => path.endsWith(`/${r.finding.id}`)) : undefined;
      return json({ finding: {}, ...one, controls: sc.findingControls ?? [], occurrences: sc.occurrences ?? [], reported_by: sc.sources?.reported_by ?? [], also_reported_by: sc.sources?.also_reported_by ?? [] });
    }
    if (path === '/api/v1/inventory' || path === '/api/v1/inventory/components') {
      if (sc.inventory?.error) return json({ type: 'u', title: 'boom', status: 500 }, 500);
      if (path.endsWith('/components')) return json({ components: sc.inventory?.components ?? [], total: sc.inventory?.total ?? (sc.inventory?.components ?? []).length, truncated: sc.inventory?.truncated ?? false });
      return json({ assets: sc.inventory?.assets ?? [] });
    }
    if (/^\/api\/v1\/applications\/[^/]+\/components$/.test(path)) {
      return json({
        components: sc.inventory?.components ?? [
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
        ],
        total: sc.inventory?.total ?? sc.inventory?.components?.length ?? 1,
        truncated: sc.inventory?.truncated ?? false,
      });
    }
    if (path === '/api/v1/vulnerabilities/matrix') {
      if (sc.vulnerabilityMatrix === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      const data = typeof sc.vulnerabilityMatrix === 'function'
        ? sc.vulnerabilityMatrix(new URL(url, 'http://x').searchParams)
        : sc.vulnerabilityMatrix;
      return json(data ?? { points: [], packages: [], total_points: 0, total_packages: 0, without_epss: 0, without_cvss: 0, unscored: 0 });
    }
    if (path.startsWith('/api/v1/vulnerabilities/')) {
      if (sc.vuln?.error) return json({ type: 'u', title: 'boom', status: 500 }, 500);
      const id = decodeURIComponent(path.split('/')[4] ?? '');
      if (path.endsWith('/refresh') && sc.vuln?.refresh) return json({ type: 'u', title: 'x', ...sc.vuln.refresh }, sc.vuln.refresh.status);
      if (path.endsWith('/impact')) return json(sc.vuln?.impact ?? { id, findings: 0, open: 0, applications: [] });
      const record = sc.vuln?.record;
      return json(record ? { id, known: true, record, links: (record as { links?: string[] }).links ?? [] } : { id, known: false, links: [`https://nvd.nist.gov/vuln/detail/${id}`] });
    }
    if (/^\/api\/v1\/(applications|findings)\/[^/]+\/running$/.test(path)) {
      return sc.running === 'error' ? json({ type: 'u', title: 'boom', status: 500 }, 500) : json(sc.running ?? { items: [], configured: false });
    }
    if (/^\/api\/v1\/findings\/[^/]+\/tickets$/.test(path)) {
      return sc.findingTickets === 'error' ? json({ type: 'u', title: 'boom', status: 500 }, 500) : json(sc.findingTickets ?? { tickets: [] });
    }
    if (path.startsWith('/api/v1/tickets/') && !path.endsWith('/retry') && init?.method === 'POST') {
      const { status, name, ...answer } = sc.ticketHand ?? {};
      if (status) return json({ type: 'u', title: answer.title, status }, status);
      if (path.endsWith('/assign')) return json({ assigned: true, name });
      if (!path.endsWith('/link')) return new Response(null, { status: 204 });
      if (answer.ticket && typeof sc.findingTickets === 'object') sc.findingTickets = { ...sc.findingTickets, tickets: [answer.ticket] };
      return json({ matched: 1, linked: 1, has_ticket: 0, not_open: 0, failed: [], ...answer });
    }
    if (path === '/api/v1/tickets' && init?.method === 'POST') {
      if (sc.askTickets && 'status' in sc.askTickets) return json({ type: 'u', ...sc.askTickets }, sc.askTickets.status);
      const n = (JSON.parse(String(init.body)) as { ids?: string[] }).ids?.length ?? 3;
      const answer = { matched: n, asked: n, has_ticket: 0, not_open: 0, failed: [], ...sc.askTickets };
      if (answer.asked && typeof sc.findingTickets === 'object') sc.findingTickets = { ...sc.findingTickets, before: false, waiting: { finding_id: 'f-1', status: 'reserved', attempts: 0, next_attempt_at: '2026-12-31T10:00:00Z', updated_at: '2026-12-31T10:00:00Z' } };
      return json(answer, 202);
    }
    if (path.startsWith('/api/v1/findings/') && path.endsWith('/events')) return json({ items: sc.events?.length ? sc.events : null });
    if (path === '/api/v1/vex' && init?.method === 'POST') {
      const dry = url.includes('dryRun=true');
      const answer = (dry ? sc.vex?.preview : sc.vex?.applied) ?? {};
      if ('status' in answer) return json({ type: 'u', title: 'x', ...answer }, answer.status);
      return json({ format: 'openvex', dry_run: dry, statements: 1, matched: 0, applied: 0, unchanged: 0, stale: 0, rejected: [], unmatched: [], failed: [], changes: [], ...answer });
    }
    if (path === '/api/v1/findings/bulk' && init?.method === 'POST') {
      return json(sc.bulk ?? { matched: 2, updated: 1, unchanged: 0, failed: [{ id: 'f-2-0000-0000', error: 'your role does not allow this on its application' }] });
    }
    if (path.startsWith('/api/v1/findings/') && (init?.method ?? 'GET') === 'PATCH') {
      const st = sc.patch ?? 200;
      if (st === 409) return json({ type: 'https://rampart.aspm.dev/problems/conflict-version', title: 'The finding was changed by someone else.', status: 409, request_id: 'req_409' }, 409);
      if (st === 400) return json({ type: 'https://rampart.aspm.dev/problems/validation', title: 'a duplicate needs the id of the finding it duplicates, and it cannot be itself', status: 400 }, 400);
      return json(sc.patchMentioned ? { ...finding(1), mentioned: sc.patchMentioned } : finding(1));
    }
    if (path === '/api/v1/taxonomies') {
      const items = (sc.taxonomies ?? [{ id: 'owasp-top10-2021', name: 'OWASP Top 10', version: '2021' }]).map((f) => ({ source: 'https://owasp.org/Top10/', kind: 'cwe', controls: 10, ...f }));
      return json({ items });
    }
    if (path.startsWith('/api/v1/taxonomies/') && path.endsWith('/history')) {
      return json({ days: sc.taxonomyHistory ?? [] });
    }
    if (path.startsWith('/api/v1/taxonomies/') && path.endsWith('/attestations') && init?.method === 'POST') {
      return json({ id: 'at-1', status: 'passed', note: 'x', attested_by: 'user:sara@acme.example', attested_at: '2026-11-16T10:00:00Z', expires_at: '2027-11-16T10:00:00Z' }, 201);
    }
    if (path.startsWith('/api/v1/taxonomies/') && path.endsWith('/status')) {
      if (sc.taxonomyStatus === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      if (sc.taxonomyStatus && 'refused' in sc.taxonomyStatus) return json({ type: 'u', title: 'not-found', status: 404, detail: sc.taxonomyStatus.refused }, 404);
      const id = path.split('/')[4] ?? '';
      const body = (sc.taxonomyStatus as Record<string, { status: Record<string, unknown>[] }> | undefined)?.[id] ?? { status: [] };
      return json({ id, name: id, version: '1', source: 'https://owasp.org/Top10/', kind: 'cwe', controls: body.status.length, evaluated_at: '2026-11-12T10:00:00Z', window_days: 30, ...body });
    }
    if (path === '/api/v1/me/access') {
      if (sc.accessFails) return json({ type: 'u', title: 'boom', status: 500 }, 500);
      const tenant = sc.role ?? 'triager';
      const held = (roles: Record<string, string> = {}) => Object.fromEntries(Object.entries(roles).map(([place, r]) => [place, [...new Set([...permissionsOf(tenant, sc), ...permissionsOf(r, sc)])]]));
      return json({
        role: tenant, permissions: [...permissionsOf(tenant, sc), ...(sc.tenantPermissions ?? [])], applications: sc.access ?? {}, application_permissions: held(sc.access),
        hierarchies: sc.hierarchyAccess ?? {}, hierarchy_permissions: held(sc.hierarchyAccess),
      });
    }
    const endable = /^\/api\/v1\/(sessions|tokens)(?:\/(.+))?$/.exec(path);
    if (endable) {
      const what = endable[1] as 'sessions' | 'tokens';
      const list = sc[what];
      if (list === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      if (init?.method !== 'DELETE') return json(list ?? { everyone: false, total: 0, items: [] });
      if (!list?.items.some((x) => x.id === endable[2])) return json({ type: 'u', title: 'It was not found, or it ended already', status: 404 }, 404);
      const items = list.items.filter((x) => x.id !== endable[2]);
      Object.assign(sc, { [what]: { ...list, items, total: list.total - 1 } });
      return new Response(null, { status: 204 });
    }
    if (path === '/api/v1/assistants') {
      if (sc.assistants === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      return json(sc.assistants ?? { everyone: false, items: [] });
    }
    if (path.startsWith('/api/v1/assistants/') && init?.method === 'DELETE') {
      const id = path.split('/').pop();
      if (sc.assistants === undefined || sc.assistants === 'error' || !sc.assistants.items.some((a) => a.id === id)) return json({ type: 'u', title: 'Assistant not found', status: 404 }, 404);
      sc.assistants = { ...sc.assistants, items: sc.assistants.items.filter((a) => a.id !== id) };
      return new Response(null, { status: 204 });
    }
    if (path === '/api/v1/vulnerabilities') {
      if (sc.vulnerabilityList === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      return json(sc.vulnerabilityList?.(new URL(url, 'http://x').searchParams) ?? { items: [], total: 0 });
    }
    if (path === '/api/v1/people') {
      if (sc.people === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      const pages = sc.people ?? [{ items: [], total: 0 }];
      return json(pages[Number(new URL(url, 'http://x').searchParams.get('cursor') ?? 0)]);
    }
    if (path === '/api/v1/roles') {
      if (sc.customRoles === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      return json({ items: [...builtinRoles.items, ...(sc.customRoles ?? [])], permissions: builtinRoles.permissions });
    };
    if (path === '/api/v1/hierarchy') {
      if (sc.hierarchy === 'error') return json({ title: 'Failed to list hierarchy rollups', status: 500 }, 500);
      return json({ items: sc.hierarchy ?? [] });
    }
    if (path === '/api/v1/access-bindings') {
      if (sc.bindings === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      if ((init?.method ?? 'GET') === 'POST') return json({ id: 'bn-new' }, 201);
      return json({ items: sc.bindings ?? null });
    }
    if (path.startsWith('/api/v1/access-bindings/')) return json(null, 204);
    if (path === '/api/v1/audit') {
      if (sc.audit === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      const pages = sc.audit ?? [{ items: [] }];
      const i = Math.min(auditCalls++, pages.length - 1);
      return json(pages[i]);
    }
    if (path === '/api/v1/notifications') {
      if (sc.notifications === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      return json(sc.notifications ?? { items: null, unread: 0 });
    }
    if (path === '/api/v1/notifications/read') return json(null, 204);
    if (path === '/api/v1/applications') {
      if (sc.apps === 'error') return json({ type: 'https://rampart.aspm.dev/problems/internal', title: 'Failed to list applications', status: 500, request_id: 'req_apps' }, 500);
      return json({ items: sc.apps?.length ? sc.apps : null });
    }
    if (path.startsWith('/api/v1/applications/') && path.endsWith('/changes')) {
      if (sc.appChanges === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      return json(sc.appChanges ?? { application: 'x', from: '2026-10-19', to: '2026-11-17', days: 30, summary: { new: 0, closed: 0, reopened: 0, open_at_start: 0, open_at_end: 0, previous: { from: '', to: '', new: 0, closed: 0 } }, daily: [], new: [], closed: [], reopened: [], open: [], truncated: [] });
    }
    if (path.startsWith('/api/v1/applications/') && path.endsWith('/compliance')) {
      if (sc.appCompliance === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      return json(sc.appCompliance ?? { application: 'x', evaluated_at: '2026-11-17T00:00:00Z', frameworks: [], not_in_scope: [] });
    }
    if (path.startsWith('/api/v1/applications/') && path.endsWith('/trend')) {
      const points = Array.from({ length: 14 }, (_, i) => ({ day: `2026-11-${String(i + 1).padStart(2, '0')}`, critical: i % 3, high: 4 + (i % 2), medium: 6, low: 2, new: i % 4, fixed: 1 + (i % 3) }));
      return json({ days: 14, points, aging: { under_30: 5, d30_90: 3, d90_180: 1, over_180: 1 }, due: { overdue: 2, in_7_days: 1, in_30_days: 4, later: 3, paused: 0, none: 0 } });
    }
    if (path.startsWith('/api/v1/applications/') && path.endsWith('/freshness')) {
      return json({
        feeds: [
          { name: 'cisa_kev', display_name: 'CISA KEV', status: 'success', last_sync: '2026-11-20T05:00:00Z' },
        ],
        analyzers: [],
      });
    }
    if (path.startsWith('/api/v1/applications/') && path.endsWith('/sources')) {
      return json({ items: [] });
    }
    if (path.startsWith('/api/v1/applications/') && path.endsWith('/codeowners')) {
      if (sc.codeowners === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      return json({ content: '', rules: [], invalid_lines: [], ...sc.codeowners });
    }
    if (path === '/api/v1/teams') return json({ teams: sc.teams ?? [] });
    if (path.startsWith('/api/v1/applications/') && path.endsWith('/ownership')) {
      if (sc.ownership === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      const now = { from_codeowners: true, assigned_team: '', ...sc.ownership };
      if ((init?.method ?? 'GET') === 'GET') return json(now);
      return json({ ...now, ...JSON.parse(String(init?.body ?? '{}')), updated_by: 'user:sara@acme.example', updated_at: '2026-12-26T10:00:00Z', applied: { findings: 5, changed: 3 } });
    }
    if (path.startsWith('/api/v1/applications/') && path.endsWith('/catalog-info')) {
      if (sc.catalogInfo === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      return json({ content: '', entities: [], ...sc.catalogInfo });
    }
    if (path.startsWith('/api/v1/applications/') && path.endsWith('/releases')) {
      if (sc.releases === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      return json(sc.releases ?? { patterns: [], releases: [] });
    }
    if (path.startsWith('/api/v1/applications/') && path.endsWith('/provenance')) {
      return json(sc.provenance ?? { items: [], configured: false, issuers: [] });
    }
    if (path.startsWith('/api/v1/applications/') && path.endsWith('/summary')) {
      const page = sc.appPages?.[path.split('/')[4] ?? ''];
      return page ? json(page) : json({ type: 'https://rampart.aspm.dev/problems/not-found', title: 'Application not found', status: 404 }, 404);
    }
    if (path === '/api/v1/dashboards/overview') {
      if (sc.overview === 'error') return json({ type: 'https://rampart.aspm.dev/problems/internal', title: 'Failed', status: 500, request_id: 'req_ov' }, 500);
      return json(sc.overview ?? overviewData());
    }
    if (path === '/api/v1/views') return json({ views: sc.views ?? [] });
    if (path === '/api/v1/groups') {
      if (sc.groups === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      if (init?.method === 'POST') {
        const b = typeof init?.body === 'string' ? JSON.parse(init.body) : {};
        return json(findingGroup(9, { name: b.name, description: b.description, application_id: b.application_id }), 201);
      }
      if (new URL(url, 'http://x').searchParams.get('finding')) return json({ groups: sc.groupsOfFinding ?? [] });
      return json({ groups: sc.groups ?? [] });
    }
    if (path.startsWith('/api/v1/groups/')) {
      const parts = path.split('/');
      const grpId = decodeURIComponent(parts[4] ?? '');
      if (parts.length === 6 && parts[5] === 'members') {
        return json(null, 204);
      }
      if (parts.length === 6 && parts[5] === 'ticket') {
        return json({ group_id: grpId, ticket: { status: 'reserved' } }, 202);
      }
      if (init?.method === 'DELETE') {
        return json(null, 204);
      }
      const grp = (Array.isArray(sc.groups) ? sc.groups : []).find((g) => g.id === grpId) ?? findingGroup(1, { id: grpId });
      const fIds = sc.groupFindings?.[grpId] ?? ['f-1', 'f-2'];
      if (init?.method === 'PATCH') return sc.groupRefusal ? json({ title: sc.groupRefusal, status: 400 }, 400) : json(grp);
      return json({ group: grp, finding_ids: fIds, applications: sc.groupApps ?? [] });
    }
    if (path === '/api/v1/dashboards/charts') {
      if (sc.charts === 'error') return json({ type: 'u', title: 'boom', status: 500, request_id: 'req_ch' }, 500);
      return json(sc.charts ?? tenantCharts(Number(new URL(url, 'http://x').searchParams.get('days'))));
    }
    if (path === '/api/v1/retention') {
      if (sc.retention === 'error') return json({ title: 'Could not read the retention policies', status: 500 }, 500);
      return json(sc.retention ?? { enabled: true, periods: [], resources: [], problems: [] });
    }
    if (path === '/api/v1/limits') {
      if (sc.limits === 'error') return json({ title: 'Could not read the limits of the tenant', status: 500 }, 500);
      return json(sc.limits ?? { uploads_per_hour: { limit: 1000, used: 0, set_by: 'platform', resets_at: '2026-12-23T11:00:00Z' }, report_bytes: { limit: 536870912, set_by: 'platform' }, requests_per_second: 50 });
    }
    if (path === '/api/v1/settings') return json({ riskAcceptanceApproval: false, riskAcceptanceMaxDays: 90 });
    if (path === '/api/v1/risk-acceptances' && (init?.method ?? 'GET') === 'POST') {
      if (sc.accept === 400) return json({ type: 'https://rampart.aspm.dev/problems/validation', title: 'this tenant allows an acceptance of at most 90 days', status: 400 }, 400);
      return json({ acceptance: acceptance(9, { status: sc.accept === 'pending' ? 'pending' : 'approved' }), applied: sc.accept === 'pending' ? 0 : 1, skipped: [] }, 201);
    }
    if (path === '/api/v1/risk-acceptances') {
      const status = new URL(url, 'http://x').searchParams.get('status');
      const all = sc.acceptances ?? [];
      const items = status ? all.filter((a) => a.status === status) : all;
      return json({ items: items.length ? items : null });
    }
    if (path.startsWith('/api/v1/risk-acceptances/') && path.endsWith('/proofs')) {
      if (init?.method === 'POST') {
        if (sc.proofUpload === 422) return json({ type: 'https://rampart.aspm.dev/problems/validation', title: 'proof refused: .docx files are not accepted; use PDF, PNG, JPEG, plain text, Markdown or a saved e-mail (.eml)', status: 422 }, 422);
        return json({ id: 'p-new', name: 'new.pdf', content_type: 'application/pdf', size_bytes: 10, uploaded_by: 'user:sara@acme.example', uploaded_at: '2026-11-12T10:00:00Z' }, 201);
      }
      return json({ items: sc.proofs ?? [] });
    }
    if (path.startsWith('/api/v1/risk-acceptances/')) {
      const parts = path.split('/');
      if ((init?.method ?? 'GET') === 'POST') {
        if (sc.decide === 400) return json({ type: 'https://rampart.aspm.dev/problems/validation', title: 'the person who asked cannot approve their own risk acceptance', status: 400 }, 400);
        return json({ acceptance: acceptance(1), applied: 1, skipped: [] });
      }
      const found = (sc.acceptances ?? []).find((a) => a.id === parts[4]);
      return found ? json(found) : json({ title: 'Not found', status: 404 }, 404);
    }
    // Connectors are resources (D82): listed, described and validated, never created here.
    if (path === '/api/v1/connectors') {
      if (sc.connectors === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      if (sc.connectors) return json({ items: sc.connectors });
      // Each with the catalogue's kind, as GET /api/v1/connectors sends it (docs/50).
      return json({ items: [
        { name: 'jira-container-binding', type: 'externalTracker', kind: 'tracker', direction: 'bidirectional', enabled: true, managed_by: 'resource',
          spec: { externalTracker: { trackerRef: { scope: 'cluster', name: 'jira-tracker' }, defaultProject: 'SEC' } },
          status: { conditions: [{ type: 'Connected', status: 'True', reason: 'AuthOK', message: 'Connected to jira-tracker' }] } },
        { name: 'jira-sec', type: 'jira', kind: 'tracker', direction: 'bidirectional', enabled: true, managed_by: 'resource',
          status: { conditions: [{ type: 'Connected', status: 'True', reason: 'AuthOK', message: 'Connector verified successfully' }] } },
        { name: 'slack-appsec', type: 'slack', kind: 'notifier', direction: 'outbound', enabled: true, managed_by: 'resource',
          status: { conditions: [{ type: 'Connected', status: 'Unknown', reason: 'PendingVerification', message: 'Connector registered, connection not yet tested' }] } },
        { name: 'chat-sec', type: 'plugin', kind: 'notifier', direction: 'outbound', enabled: true, managed_by: 'resource', spec: { plugin: { name: 'google-chat' } },
          status: { conditions: [{ type: 'Connected', status: 'Unknown', reason: 'NotProbed', message: 'A declarative notifier has no check request; the first delivery tests it' }] } },
      ] });
    }
    // D94: tools installed as data.
    if (path === '/api/v1/integration-packages') {
      // What the server answered before the fix: a parser package with null lists (Go nil slices).
      if (sc.packages === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      if (sc.packages) return json({ items: sc.packages });
      if (sc.packagesNull) return json({ items: [{ name: 'pip-audit', kind: 'parser', runtime: 'mapping', version: '1.0.0', egress: null, secrets: null, config: null, used_by: null, updated_at: '2026-11-16T10:00:00Z' }] });
      return json({ items: [
        { name: 'google-chat', kind: 'notifier', runtime: 'declarative', version: '1.0.0', description: 'Google Chat spaces', egress: ['chat.googleapis.com'],
          secrets: ['webhookUrl'], config: ['space', 'style'], used_by: ['chat-sec'], updated_at: '2026-11-16T10:00:00Z',
          config_schema: { type: 'object', required: ['space'], properties: { space: { type: 'string', description: 'The space to post in' }, style: { type: 'string', enum: ['card', 'text'] } } } },
        { name: 'acme-wasm', kind: 'parser', runtime: 'wasm', version: '0.1.0', egress: [], secrets: [], config: [], used_by: [],
          error: 'runtime "wasm": code runtimes are tier 2', updated_at: '2026-11-16T10:00:00Z' },
      ] });
    }
    if (path === '/api/v1/connectors/catalogue') {
      return json({ items: [
        { type: 'externalTracker', name: 'External tracker container', kind: 'tracker', directions: ['outbound', 'bidirectional'], description: 'Delegates ticketing to a gRPC TrackerService container.',
          config_key: 'externalTracker', config_schema: { type: 'object' },
          secrets: [{ field: 'secrets.token', holds: 'API token', purpose: 'calls tracker API' }],
          example: 'apiVersion: rampart.aspm.dev/v1alpha1\nkind: Connector\nmetadata: {name: jira-container-binding}\nspec:\n  type: externalTracker\n  externalTracker:\n    trackerRef: {scope: cluster, name: jira-tracker}\n    defaultProject: SEC\n' },
        { type: 'slack', name: 'Slack', kind: 'notifier', directions: ['outbound'], description: 'Posts notifications.',
          config_key: 'slack', config_schema: { type: 'object' },
          secrets: [{ field: 'tokenSecretRef', holds: 'a bot token', purpose: 'posts messages' }],
          example: 'kind: Connector\nmetadata: {name: slack-appsec}\nspec:\n  type: slack\n' },
        // D190: the schemas below are what the server generates (domain.ConnectorCatalogue), copied as JSON.
        { type: 'email', name: 'Email (SMTP)', kind: 'notifier', directions: ['outbound'], description: 'Sends notifications by SMTP.',
          config_key: 'email',
          config_schema: { type: 'object', required: ['smtp', 'from', 'to'], properties: {
            from: { type: 'string' },
            smtp: { type: 'object', required: ['host', 'port'], properties: {
              credentialsSecretRef: { type: 'object', required: ['name', 'key'], properties: { key: { type: 'string' }, name: { type: 'string' } } },
              host: { type: 'string' }, port: { type: 'integer' }, tls: { type: 'boolean' },
              tlsMode: { type: 'string', enum: ['starttls', 'implicit', 'insecure'] } } },
            to: { type: 'array', items: { type: 'string' } } } },
          secrets: [{ field: 'smtp.credentialsSecretRef', holds: 'keys username and password', purpose: 'SMTP authentication' }],
          example: 'apiVersion: rampart.aspm.dev/v1alpha1\nkind: Connector\nmetadata: {name: email-appsec, namespace: <tenant-namespace>}\nspec:\n  type: email\n  email:\n    from: rampart@example.com\n---\napiVersion: v1\nkind: Secret\nmetadata: {name: email-appsec-smtp, namespace: <tenant-namespace>}\nstringData:\n  username: <smtp-user>\n',
          example_name: 'email-appsec',
          example_config: { from: 'rampart@example.com', smtp: { credentialsSecretRef: { name: 'email-appsec-smtp' }, host: 'smtp.example.com', port: 587, tlsMode: 'starttls' }, to: ['appsec@example.com'] } },
        { type: 'webhook', name: 'Generic webhook', kind: 'notifier', directions: ['outbound'], description: 'Sends signed JSON.',
          config_key: 'webhook',
          config_schema: { type: 'object', required: ['url'], properties: {
            format: { type: 'string', enum: ['cloudevents', 'raw'] }, headers: { type: 'object', additionalProperties: { type: 'string' } },
            secretRef: { type: 'object', required: ['name', 'key'], properties: { key: { type: 'string' }, name: { type: 'string' } } }, url: { type: 'string' } } },
          secrets: [{ field: 'secretRef', holds: 'the HMAC key', purpose: 'signs each delivery' }],
          example: 'kind: Connector\nmetadata: {name: siem-webhook}\nspec:\n  type: webhook\n',
          example_name: 'siem-webhook', example_config: { url: 'https://siem.example.com/rampart' } },
        { type: 'plugin', name: 'Installed package', kind: 'notifier', directions: ['outbound'], description: 'A tool installed as data.',
          config_key: 'plugin',
          config_schema: { type: 'object', required: ['name'], properties: { config: { type: 'object' }, name: { type: 'string' },
            secrets: { type: 'object', additionalProperties: { type: 'object', required: ['name', 'key'], properties: { key: { type: 'string' }, name: { type: 'string' } } } } } },
          secrets: [], example: 'kind: Connector\nmetadata: {name: chat-sec}\nspec:\n  type: plugin\n',
          example_name: 'chat-sec', example_config: { name: 'google-chat' } },
      ] });
    }
    if (path === '/api/v1/licenses') {
      if (sc.spdxLicenses === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      const items = sc.spdxLicenses ?? [];
      return json({ items, list_version: items.length ? '3.29.0' : '', released_at: items.length ? '2026-09-16T00:00:00Z' : null });
    }
    if (path === '/api/v1/license-groups') {
      if (sc.licenseGroups === 'error') return json({ type: 'u', title: 'boom', status: 500 }, 500);
      const items = sc.licenseGroups ?? [];
      return json({ items, total: items.length, spdx_list_version: '3.29.0' });
    }
    if (path === '/api/v1/trackers') {
      return json({ items: [
        { scope: 'cluster', name: 'jira-tracker', enabled: true, state: 'ready', protocol: 'grpc', target: 'jira-tracker.tools.svc.cluster.local:50051', tls: 'off', timeout_seconds: 30, bound_connectors: 1 },
      ], total: 1 });
    }
    if (path.startsWith('/api/v1/trackers/events')) {
      return json({ events: [], total: 0 });
    }
    if (path === '/api/v1/trackers/test' && init?.method === 'POST') {
      return json({
        ok: true, outcome: 'succeeded', message: 'Serving: Jira Container 1.0.0', latency_ms: 4,
        provider: 'jira', display_name: 'Jira Container', version: '1.0.0',
        capabilities: ['create_issue', 'two_way_webhook'],
        declared_secrets: [{ name: 'token', holds: 'API token', required: true }],
      });
    }
    if (path === '/api/v1/ticket-trackers') {
      return json({
        configured: true,
        items: sc.ticketTrackers ?? [],
        states: sc.trackerStates ?? [],
      });
    }
    const part = /^\/api\/v1\/ticket-trackers\/[^/]+\/(screen|lookup|suggestions|mappings|preview|test-ticket|pages\/[^/]+(?:\/actions\/[^/]+)?)$/.exec(path)?.[1]?.replace(/^pages.*\/actions.*/, 'action').replace(/^pages.*/, 'page');
    if (part && sc.trackerScreen) {
      const ts = sc.trackerScreen;
      if (ts.fail === part) return json({ title: 'Bad gateway', detail: `the tracker did not answer (${part})`, status: 502 }, 502);
      if (part === 'screen') return json(ts.screen);
      if (part === 'lookup') return json(ts.choices?.(new URL(url, 'http://x').searchParams.get('search') ?? '') ?? { choices: [], more: false });
      if (part === 'preview') return json(ts.preview);
      if (part === 'page') return json(ts.page ?? { blocks: [], actions: [] });
      if (part === 'action') return json(ts.acted ?? { message: '' });
      if (part === 'test-ticket') return json(ts.testTicket);
      const body = JSON.parse(String(init?.body)) as { kind: string; values: string[]; source: string; target: string | null; target_name?: string };
      if (part === 'suggestions') return json({ items: body.values.map((source) => ({ source, choices: [], more: false, ...ts.suggestions?.[source] })) });
      const row = ts.screen.kinds.find((k) => k.kind === body.kind)?.rows.find((r) => r.source === body.source);
      if (row) row.mapping = body.target === null ? undefined : { kind: body.kind as MappingKind, source: body.source, target: body.target, target_name: body.target_name, origin: 'screen', by: 'user:admin@example.com', at: '2026-12-31T10:00:00Z' };
      return new Response(null, { status: 204 });
    }
    if (path.startsWith('/api/v1/ticket-trackers/') && init?.method === 'POST') {
      if (sc.trackerDecision) return json({ title: 'Refused', detail: 'The decision was not stored', status: sc.trackerDecision }, sc.trackerDecision);
      if (path.endsWith('/retry')) return new Response(null, { status: 202 });
      const body = JSON.parse(String(init.body)) as { connector: string };
      const s = sc.trackerStates?.find((x) => x.connector === body.connector);
      const tickets = s?.held ?? 0;
      if (s) s.held = 0;
      return json({ tickets });
    }
    if (path === '/api/v1/tickets') {
      const outbox = sc.ticketOutbox ?? [{ finding_id: 'f-1', finding_title: 'SQL Injection in /checkout', severity: 'critical', status: 'reserved', attempts: 1, next_attempt_at: '2026-11-20T10:05:00Z', updated_at: '2026-11-20T10:00:00Z' }];
      return json({
        configured: true,
        tickets: sc.tickets ?? [{ id: 't-1', connector: 'jira-container-binding', external_ref: 'SEC-104', url: 'https://jira.example.com/browse/SEC-104', state: 'open', finding_count: 1, created_at: '2026-11-20T10:00:00Z', updated_at: '2026-11-20T10:00:00Z' }],
        outbox,
      });
    }
    if (path === '/api/v1/registries') {
      return json({ configured: true, items: sc.registries ?? [] });
    }
    if (path === '/api/v1/report-ingests') {
      if (sc.reportIngestsFail) return json({ title: 'Broken', status: 500 }, 500);
      return json({ items: sc.reportIngests ?? [] });
    }
    if (path === '/api/v1/cluster-sources') {
      if (sc.clusterSourcesFail) return json({ title: 'Broken', status: 500 }, 500);
      return json({ configured: true, items: sc.clusterSources ?? [] });
    }
    if (path === '/api/v1/exceptions') {
      if (sc.exceptionsFail) return json({ title: 'Broken', status: 500 }, 500);
      return json({ configured: true, items: sc.exceptions ?? [] });
    }
    if (path === '/api/v1/reports') {
      if (sc.reports === 'error') return json({ title: 'Broken', status: 500 }, 500);
      return json({ schedules: [], items: [], ...sc.reports });
    }
    if (path === '/api/v1/dedup-policies') {
      if (sc.dedup === 'error') return json({ title: 'Broken', status: 500 }, 500);
      return json({ configured: true, items: [], set_aside: 0, ...sc.dedup });
    }
    if (path === '/api/v1/automation-policies') {
      return json({ configured: true, items: sc.automationPolicies ?? [] });
    }
    if (path === '/api/v1/automation-policies/matches') {
      const p = new URL(url, 'http://x').searchParams;
      if (sc.automationMatchesFail) return json({ title: 'Broken', status: 500 }, 500);
      const pages = sc.automationMatches?.[p.get('policy') ?? ''] ?? [];
      const i = Number(p.get('cursor') || 0);
      return json({ items: pages[i] ?? [], next_cursor: i + 1 < pages.length ? String(i + 1) : undefined });
    }
    if (path === '/api/v1/component-policies') {
      return json({ configured: true, items: sc.componentPolicies ?? [] });
    }
    if (path === '/api/v1/snapshots') {
      const app = new URL(url, 'http://x').searchParams.get('application_id');
      return json({ configured: true, items: (app ? sc.applicationSnapshots : sc.snapshots) ?? [] });
    }
    if (path === '/api/v1/coverage') {
      if (sc.coverageStatus) return json({ type: 'unsupported', title: 'Scan coverage needs PostgreSQL', status: sc.coverageStatus, request_id: 'req_cov' }, sc.coverageStatus);
      return json({ window_days: 30, required: ['sast', 'sca', 'secret', 'container'], items: sc.coverage ?? [] });
    }
    if (path === '/api/v1/identity-providers') {
      return json({ configured: true, items: sc.identityProviders ?? [] });
    }
    const retryMatch = path.match(/^\/api\/v1\/tickets\/([^/]+)\/retry$/);
    if (retryMatch && init?.method === 'POST') {
      const id = decodeURIComponent(retryMatch[1]!);
      const item = sc.ticketOutbox?.find((o) => o.finding_id === id && o.status === 'failed');
      if (!item) {
        return json({ title: 'Conflict', detail: 'There is no failed ticket for this finding', status: 409 }, 409);
      }
      item.status = 'reserved';
      item.attempts = 0;
      delete item.last_error;
      return new Response(null, { status: 202 });
    }
    if (path.startsWith('/api/v1/feeds/sync')) {
      const feedParam = new URL(path, 'http://localhost').searchParams.get('feed') || 'all';
      return json({ status: 'started', feed: feedParam, message: 'Feed synchronization initiated successfully', started_at: new Date().toISOString() }, 202);
    }
    if (path.startsWith('/api/v1/feeds/test-connection')) {
      const feedParam = new URL(path, 'http://localhost').searchParams.get('feed');
      const feedsPayload = (sc.feeds && sc.feeds !== 'error' ? (sc.feeds as { mirror?: Record<string, { url?: string }>; items?: Array<{ name: string; url: string }> }) : null);
      const mirror = feedsPayload?.mirror;
      const getUrl = (name: string, def: string) => {
        const item = feedsPayload?.items?.find((i) => i.name === name);
        if (item?.url) return item.url;
        const mirrorEntry = mirror ? (mirror as Record<string, { url?: string }>)[name] : undefined;
        if (mirrorEntry?.url) return mirrorEntry.url;
        return def;
      };

      const allResults = [
        { name: 'cisa_kev', url: getUrl('cisa_kev', 'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json'), reachable: true, status_code: 200, latency_ms: 64, message: 'Upstream reachable (HTTP 200 OK)' },
        { name: 'first_epss', url: getUrl('first_epss', 'https://epss.cyentia.com/epss_scores-current.csv.gz'), reachable: true, status_code: 200, latency_ms: 110, message: 'Upstream reachable (HTTP 200 OK)' },
        { name: 'nvd', url: getUrl('nvd', 'https://services.nvd.nist.gov/rest/json/cves/2.0'), reachable: true, status_code: 200, latency_ms: 180, message: 'Upstream reachable (HTTP 200 OK)' },
        { name: 'osv', url: getUrl('osv', 'https://osv-vulnerabilities.storage.googleapis.com'), reachable: true, status_code: 200, latency_ms: 85, message: 'Upstream reachable (HTTP 200 OK)' },
        { name: 'vulnrichment', url: getUrl('vulnrichment', 'https://github.com/cisagov/vulnrichment/archive/refs/heads/develop.zip'), reachable: true, status_code: 302, latency_ms: 140, message: 'Upstream reachable (HTTP 302 OK)' },
        { name: 'exploitdb', url: getUrl('exploitdb', 'https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv'), reachable: true, status_code: 200, latency_ms: 95, message: 'Upstream reachable (HTTP 200 OK)' },
      ];
      const results = feedParam ? allResults.filter((r) => r.name === feedParam) : allResults;
      return json({ tested_at: new Date().toISOString(), results });
    }
    if (path === '/api/v1/feeds') {
      if (sc.feeds === 'error') return json({ type: 'https://rampart.aspm.dev/problems/internal', title: 'Failed to list feeds', status: 500 }, 500);
      return json(sc.feeds ?? {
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
            last_sync: '2026-11-17T03:00:00Z',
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
            last_sync: '2026-11-17T03:00:00Z',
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
            last_sync: '2026-11-17T01:00:00Z',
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
            last_sync: '2026-11-17T01:00:00Z',
            error: null,
          },
        ],
      });
    }
    if (path === '/api/v1/connectors/validate' && init?.method === 'POST') {
      const resource = (JSON.parse(String(init.body ?? '{}')) as { resource?: string }).resource ?? '';
      return json(resource.includes('defaultProject')
        ? { valid: true }
        : { valid: false, reason: 'InvalidSpec', error: 'connector: invalid specification: jira defaultProject is required' });
    }
    if (path === '/api/v1/held-closes') {
      return json({ items: sc.heldCloses ?? [] });
    }
    if (path.startsWith('/api/v1/held-closes/') && path.endsWith('/confirm')) {
      return json({ id: path.split('/')[4], decision: 'confirmed', closed: 5 });
    }
    if (path.startsWith('/api/v1/held-closes/') && path.endsWith('/discard')) {
      return json({ id: path.split('/')[4], decision: 'discarded' });
    }
    if (path === '/api/v1/runs') {
      if (sc.runs === 'error') return json({ type: 'https://rampart.aspm.dev/problems/internal', title: 'Failed to list runs', status: 500, request_id: 'req_runs' }, 500);
      const pages = sc.runs ?? [];
      const cursor = new URL(url, 'http://x').searchParams.get('cursor');
      const idx = cursor ? Number(cursor) : 0;
      const items = pages[idx] ?? [];
      return json({ items: items.length ? items : null, next_cursor: idx + 1 < pages.length ? String(idx + 1) : '' });
    }
    if (path === '/api/v1/uploads/direct' && init?.method === 'POST') {
      if (sc.upload === 404) return json({ type: 'https://rampart.aspm.dev/problems/application-not-found', title: 'No such application', status: 404, detail: 'There is no application "x" in this tenant.' }, 404);
      return json({ ingestRunId: '00000001-aaaa-bbbb-cccc-000000000001', status: 'completed', ...(typeof sc.upload === 'object' ? sc.upload : {}) }, 201);
    }
    if (path.startsWith('/api/v1/runs/')) {
      const id = decodeURIComponent(path.split('/').pop() ?? '');
      const found = (Array.isArray(sc.runs) ? sc.runs.flat() : []).find((r) => r.id === id);
      return found ? json(found) : json({ title: 'Run not found', status: 404 }, 404);
    }
    if (path === '/api/v1/scoring') {
      if (sc.scoring) return json(sc.scoring);
      return json({
        product: 'Rampart', version: 'test', customised: false,
        risk: { base: { critical: 900, high: 600, medium: 300, low: 100 }, bands: { critical: 800, high: 500, medium: 250, low: 0 }, factors: [{ name: 'KEV', when: 'The vulnerability is on the CISA list', points: 100, reason: 'Known exploited', group: 'threat' }] },
        sla: { matrix: { critical: { critical: 3, high: 7, medium: 14, low: 30 }, high: { critical: 7, high: 14, medium: 30, low: 60 }, medium: { critical: 30, high: 45, medium: 90, low: 120 }, low: { critical: 90, high: 120, medium: 180, low: 365 } }, kevDueDate: true, maxDays: 365, startFrom: 'firstSeen', restartOnReactivation: true, pauseDuringRiskAcceptance: true },
        environments: ['production', 'staging'], application_types: ['repo'],
      });
    }
    if (path === '/api/v1/analyzers/analyze' && (init?.method ?? 'GET') === 'POST') {
      if (sc.analyzerAnalyze === 409) return json({ type: 'u', title: 'Analysis is switched off on this server (analysis.enabled)', status: 409, request_id: 'req_an' }, 409);
      if (sc.analyzerAnalyze === 500) return json({ type: 'u', title: 'boom', status: 500, request_id: 'req_an' }, 500);
      return json({ queued: sc.analyzerAnalyze ?? 3 }, 202);
    }
    if (path === '/api/v1/analyzers/events') {
      const u = new URL(url, 'http://localhost').searchParams;
      const k = [u.get('kind'), u.get('scope'), u.get('namespace') ?? '', u.get('name')].join('/');
      return json({ events: analyzerHistory[k] ?? [], total: (analyzerHistory[k] ?? []).length });
    }
    if (path === '/api/v1/analyzers/test' && (init?.method ?? 'GET') === 'POST') {
      if (sc.analyzerTest === 403) return json({ type: 'u', title: 'Forbidden', status: 403, request_id: 'req_an' }, 403);
      if (sc.analyzerTest === 500) return json({ type: 'u', title: 'boom', status: 500, request_id: 'req_an' }, 500);
      const body = typeof init?.body === 'string' ? JSON.parse(init.body) : {};
      const res: AnalyzerTestResult = sc.analyzerTest ?? { ok: true, outcome: 'succeeded', message: 'Serving: sonatype-oss-index 0.1.0, 9 package types', latency_ms: 7, detail: { target: 'sonatype-analyzer.rampart-system.svc:9090', version: '0.1.0' } };
      const ev: AnalyzerEvent = analyzerEvent(Object.keys(analyzerHistory).length + 100, { event: 'test', outcome: res.outcome, message: res.message, duration_ms: res.latency_ms, created_at: '2026-11-12T09:00:00Z' });
      const k = analyzerKey(body);
      analyzerHistory[k] = [ev, ...(analyzerHistory[k] ?? [])];
      return json({ ...res, event: ev });
    }
    if (path === '/api/v1/analyzers') {
      if (sc.analyzers === 'error') return json({ type: 'u', title: 'Failed to list analyzers', status: 500, request_id: 'req_an' }, 500);
      const items = (sc.analyzers ?? []).map((a) => ({ ...a, last_event: analyzerHistory[analyzerKey(a)]?.[0] ?? a.last_event }));
      return json({ analyzers: items.length ? items : null, total: items.length });
    }
    if (path === '/api/v1/parsers') {
      if (sc.parsers === 'error') return json({ type: 'https://rampart.aspm.dev/problems/internal', title: 'Failed to list parsers', status: 500, request_id: 'req_parsers' }, 500);
      return json({ parsers: sc.parsers ?? DEFAULT_PARSERS });
    }
    if (path === '/api/v1/findings') {
      const asked = new URL(url, 'http://x').searchParams.get('q') ?? '';
      if (sc.mine && asked.includes('owner:me')) {
        if (sc.mine === 'error') return json({ type: 'https://rampart.aspm.dev/problems/internal', title: 'Failed to list findings', status: 500, request_id: 'req_mine' }, 500);
        return json({ items: null, total: asked.includes('sla:breached') ? sc.mine.late : sc.mine.open, total_more: sc.mine.more });
      }
      if (sc.findings === 'error') return json({ type: 'https://rampart.aspm.dev/problems/internal', title: 'Failed to list findings', status: 500, request_id: 'req_1' }, 500);
      const items = sc.findings ?? [];
      return json({ items: items.length ? items : null, total: items.length, next_cursor: '' });
    }
    return json({ title: 'Not found', status: 404 }, 404);
  }));
  return calls;
}

export function renderApp(path: string) {
  const history = createMemoryHistory({ initialEntries: [path] });
  // The app tries a failed request again after 1 s and then 2 s. A test does not wait for that: it left 1 s of the 4 s that a
  // findBy waits, and a busy machine needs more.
  const client = makeQueryClient();
  client.setDefaultOptions({ ...client.getDefaultOptions(), queries: { ...client.getDefaultOptions().queries, retryDelay: 0 } });
  return { history, client, ...render(<App history={history} client={client} />) };
}

/** What the server lists by default: cluster parsers and one parser package the tenant installed (D98). */
const DEFAULT_PARSERS: ParserDescriptor[] = [
  { id: 'cluster:sarif', name: 'SARIF 2.1.0 Parser', kind: 'parser', version: '2.1.0', support_level: 'cluster', description: 'OASIS SARIF 2.1.0' },
  { id: 'cluster:cyclonedx', name: 'CycloneDX Parser (JSON/XML)', kind: 'parser', version: '1.6.0', support_level: 'cluster', description: 'CycloneDX SBOM, VDR and VEX' },
  { id: 'cluster:trivy', name: 'Trivy Parser (JSON)', kind: 'parser', version: '2', support_level: 'cluster', description: 'Trivy JSON' },
  { id: 'cluster:semgrep', name: 'Semgrep Parser (JSON)', kind: 'parser', version: '1', support_level: 'cluster', description: 'Semgrep JSON' },
  { id: 'mapping:pip-audit', name: 'pip-audit (Declarative)', kind: 'parser', version: '1.0.0', support_level: 'community', description: 'Declarative mapping parser for pip-audit (sca)' },
];
