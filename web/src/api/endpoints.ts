import { del, get, patch, post, put, ProblemError, setCsrfToken } from './client';
import type { AccessTokens, SignIns, GateVerdict, Ownership, TeamCount, RiskHistory, TenantCharts, AppSummary, Assistant, Assistants, DedupPolicies, Reports, RunningImages, ApplicationPage, ApplicationFreshness, ApplicationReleases, CatalogInfo, Codeowners, SBOMListResponse, SBOMDiff, ComponentHistory, ApplicationScanSource, ApplicationScanSourcesResponse, AcceptanceBody, AcceptanceOutcome, AcceptanceStatus, AccessBinding, AppNotification, Attestation, ControlStatus, Taxonomy, TaxonomyStatus, MyAccess, AuditEntry, AuditFilter, CorrelatedRef, FindingEvent, FindingSources, HeldClose, NotificationList, FindingRow, FindingDetail, Occurrence, Page, Permissions, RunRow, Reporter, RiskAcceptance, Session, TenantRef, HierarchyUnit, TenantLimits, TenantRetention, TenantSettings, TriageBody, TriageResult, BulkBody, BulkResult, Person, VulnerabilitySummary, VulnerabilityMatrix, Proof, RoleCatalogue, UiConfig, Overview, SavedView, FindingGroup, FindingGroupDetail,
  GroupBody, ParserDescriptor, AnalyzerItem, AnalyzerEvent, AnalyzerRef, AnalyzerTestResult, AnalyzeResponse, PackageEvidence, PackageVersions, VulnerabilityDetail, VulnerabilityImpact, AppCompliance, ApplicationChanges, FindingControl, ScoringResponse, ApplicationContextUpdate, TrackerContainerItem, TrackerEvent, TrackerRefKey, TrackerTestResult, TicketQueueResponse, FindingTickets, AskedTickets, LinkedTicket, TicketTrackerItem, TrackerState, TrackerScreen, TrackerChoice, TrackerSuggestion, MappingKind, TicketPreview, TestTicket, PageContent, PageResult, ConnectorSummary, IntegrationPackageItem, LicenseGroupList, SPDXLicenseList, PackageRegistryItem, ComponentPolicyItem, AutomationPolicyItem, ClusterSourceItem, ReportIngestItem, ExceptionItem, AutomationMatch, TenantSnapshotItem, TenantCoverageResponse, IdentityProviderSummary, ProvenanceList, VEXImportReport,
} from './types';

export const getUiConfig = () => get<UiConfig>('/api/v1/ui-config');
/** The same, with the sign-in methods of one tenant: its own identity providers are listed for it only. */
export const getTenantUiConfig = (tenant: string, signal?: AbortSignal) =>
  get<UiConfig>(`/api/v1/ui-config?tenant=${encodeURIComponent(tenant)}`, { signal });

/** 401 means "not signed in": a normal answer, so it resolves to null. */
export async function getSession(): Promise<Session | null> {
  try {
    const s = await get<Session>('/auth/session');
    setCsrfToken(s.csrfToken);
    return s;
  } catch (e) {
    if (e instanceof ProblemError && e.status === 401) {
      setCsrfToken('');
      return null;
    }
    throw e;
  }
}

export const getPermissions = () => get<Permissions>('/api/v1/me/permissions');
export const getTenants = async () => (await get<TenantRef[] | null>('/api/v1/me/tenants')) ?? [];
export const switchTenant = (slug: string) => post<void>('/auth/tenant', { tenant: slug });
/** Ends the session. When it was made by an identity provider that has a logout of its own, the answer says where the
 * browser goes next (the provider's logout page); otherwise there is no body. */
export const logout = () => post<{ redirectTo?: string } | undefined>('/auth/logout');

/**
 * Break-glass local administrator sign-in (docs/16 D3). JSON only; a 204 means the session cookie
 * is set. Failures are problems: 401 wrong credentials, 429 locked or throttled, 403 turned off.
 */
export const localLogin = (body: { tenant?: string; username: string; password: string }) =>
  post<void>('/auth/local/login', body);

/** Browser navigation target for sign-in; never fetched. */
export function loginUrl(tenant: string, returnTo: string, idp?: string): string {
  const sp = new URLSearchParams();
  if (tenant) sp.set('tenant', tenant);
  sp.set('return_to', returnTo);
  if (idp) sp.set('idp', idp);
  return `/auth/login?${sp.toString()}`;
}

interface RawPage {
  items?: FindingRow[] | null;
  next_cursor?: string;
  total?: number;
  total_more?: boolean;
}

/** Default sort is -score (docs/16 D16). The backend sends next_cursor and total, with total_more past 10,000. */
export async function listFindings(args: {
  q: string;
  sort: string;
  cursor?: string;
  limit?: number;
  signal?: AbortSignal;
}): Promise<Page<FindingRow>> {
  const raw = await get<RawPage>('/api/v1/findings', {
    query: { q: args.q, sort: args.sort, cursor: args.cursor, limit: args.limit ?? 100 },
    signal: args.signal,
  });
  return {
    items: raw.items ?? [],
    nextCursor: raw.next_cursor ?? '',
    total: raw.total,
    totalMore: raw.total_more ?? false,
  };
}

/** Newest first; the cursor is signed by the server and opaque here (docs/16 D16). */
export async function listRuns(args: { cursor?: string; limit?: number; signal?: AbortSignal }): Promise<Page<RunRow>> {
  const raw = await get<{ items?: RunRow[] | null; next_cursor?: string }>('/api/v1/runs', {
    query: { cursor: args.cursor, limit: args.limit ?? 50 },
    signal: args.signal,
  });
  return { items: raw.items ?? [], nextCursor: raw.next_cursor ?? '' };
}

/** What the CI gate answered, the build asked last first (D266). */
export async function listGateVerdicts(args: { application?: string; outcome?: string; cursor?: string; signal?: AbortSignal }): Promise<Page<GateVerdict>> {
  const raw = await get<{ items?: GateVerdict[] | null; next_cursor?: string }>('/api/v1/gate-verdicts', {
    query: { application: args.application, outcome: args.outcome || undefined, cursor: args.cursor },
    signal: args.signal,
  });
  return { items: raw.items ?? [], nextCursor: raw.next_cursor ?? '' };
}

export const getRun = (id: string, signal?: AbortSignal) => get<RunRow>(`/api/v1/runs/${encodeURIComponent(id)}`, { signal });

/** Upload a security report directly from the UI (docs/13 §1, Phase 2 MVP). */
export function uploadReport(file: File, options?: { source?: string; application?: string; track?: string; format?: string; createApplication?: boolean }) {
  const fd = new FormData();
  fd.append('file', file, file.name);
  if (options?.source) fd.append('source', options.source);
  if (options?.application) fd.append('application', options.application);
  if (options?.track) fd.append('track', options.track);
  if (options?.format) fd.append('format', options.format);
  // Only when an application is named: the choice is explicit, so a typo does not make an application (docs/28 §10).
  if (options?.application && options.createApplication !== undefined) fd.append('createApplication', String(options.createApplication));
  return post<{ ingestRunId: string; status: string; application?: string; applicationCreated?: boolean; warnings?: string[] }>('/api/v1/uploads/direct', fd);
}

/** Decide findings of an application from a VEX document. A dry run says what it would do and changes nothing (docs/16 D277). */
export const importVEX = (application: string, document: Blob, dryRun: boolean) =>
  post<VEXImportReport>('/api/v1/vex', document, { query: { application, dryRun: dryRun || undefined } });

/** Change a finding's state. `version` is the one the analyst saw; a stale one is a 409 (docs/16 D38). */
export const triageFinding = (id: string, body: TriageBody, version: number | undefined) =>
  patch<TriageResult>(`/api/v1/findings/${encodeURIComponent(id)}`, body, version === undefined ? undefined : { headers: { 'If-Match': `"${version}"` } });

/** Proof files of a risk acceptance (D60); the download link is the API path, served as an attachment. */
export const listProofs = (id: string, signal?: AbortSignal) =>
  get<{ items: Proof[] }>(`/api/v1/risk-acceptances/${encodeURIComponent(id)}/proofs`, { signal }).then((r) => r.items ?? []);
export const proofHref = (id: string, proof: string) => `/api/v1/risk-acceptances/${encodeURIComponent(id)}/proofs/${encodeURIComponent(proof)}`;
export function uploadProof(id: string, file: File) {
  const fd = new FormData();
  fd.append('file', file, file.name);
  return post<Proof>(`/api/v1/risk-acceptances/${encodeURIComponent(id)}/proofs`, fd);
}

/** Decide many findings at once, by ids or by the current filter (docs/16 D38, D59). */
export const bulkTriage = (body: BulkBody) => post<BulkResult>('/api/v1/findings/bulk', body);

/** Fetch complete finding detail by id (including risk breakdown, occurrences, reported_by). */
export const getFinding = (id: string, signal?: AbortSignal) =>
  get<FindingDetail>(`/api/v1/findings/${encodeURIComponent(id)}`, { signal });

export async function getFindingSources(id: string, signal?: AbortSignal): Promise<FindingSources> {
  const raw = await get<{ reported_by?: Reporter[] | null; also_reported_by?: CorrelatedRef[] | null }>(`/api/v1/findings/${encodeURIComponent(id)}`, { signal });
  return { reported_by: raw.reported_by ?? [], also_reported_by: raw.also_reported_by ?? [] };
}
/** All concrete occurrences of this finding from reporting scanners with raw & normalized data. */
export async function getFindingOccurrences(id: string, signal?: AbortSignal): Promise<Occurrence[]> {
  const raw = await get<{ occurrences?: Occurrence[] | null }>(`/api/v1/findings/${encodeURIComponent(id)}`, { signal });
  return raw.occurrences ?? [];
}
/** The package a scanner named for a finding, read from its latest occurrence; null for a finding with none (a query may not return undefined). */
export async function getFindingPackage(id: string, signal?: AbortSignal): Promise<(PackageEvidence & { versions?: PackageVersions }) | null> {
  const raw = await get<{ occurrences?: { location?: { package?: PackageEvidence } }[] | null; package?: PackageVersions }>(`/api/v1/findings/${encodeURIComponent(id)}`, { signal });
  const pkg = (raw.occurrences ?? []).find((o) => o.location?.package)?.location?.package;
  return pkg ? { ...pkg, versions: raw.package } : null;
}
export const getVulnerability = (id: string, signal?: AbortSignal) => get<VulnerabilityDetail>(`/api/v1/vulnerabilities/${encodeURIComponent(id)}`, { signal });
export const refreshVulnerability = (id: string, signal?: AbortSignal) => post<VulnerabilityDetail>(`/api/v1/vulnerabilities/${encodeURIComponent(id)}/refresh`, {}, { signal });
export const getVulnerabilityImpact = (id: string, signal?: AbortSignal) => get<VulnerabilityImpact>(`/api/v1/vulnerabilities/${encodeURIComponent(id)}/impact`, { signal });
/** The compliance controls an open finding counts against, with its deadline. */
export async function getFindingControls(id: string, signal?: AbortSignal): Promise<FindingControl[]> {
  const raw = await get<{ controls?: FindingControl[] | null }>(`/api/v1/findings/${encodeURIComponent(id)}`, { signal });
  return raw.controls ?? [];
}
export async function getFindingEvents(id: string, signal?: AbortSignal): Promise<FindingEvent[]> {
  const raw = await get<{ items?: FindingEvent[] | null }>(`/api/v1/findings/${encodeURIComponent(id)}/events`, { signal });
  return raw.items ?? [];
}

export const requestAcceptance = (body: AcceptanceBody) => post<AcceptanceOutcome>('/api/v1/risk-acceptances', body);
export async function listAcceptances(status: AcceptanceStatus | '', signal?: AbortSignal): Promise<RiskAcceptance[]> {
  const raw = await get<{ items?: RiskAcceptance[] | null }>('/api/v1/risk-acceptances', { query: { status }, signal });
  return raw.items ?? [];
}
export const getAcceptance = (id: string, signal?: AbortSignal) => get<RiskAcceptance>(`/api/v1/risk-acceptances/${encodeURIComponent(id)}`, { signal });
export const decideAcceptance = (id: string, action: 'approve' | 'reject' | 'revoke', note?: string) =>
  post<unknown>(`/api/v1/risk-acceptances/${encodeURIComponent(id)}/${action}`, note ? { note } : {});

export async function listHeldCloses(decision?: string, signal?: AbortSignal): Promise<HeldClose[]> {
  const raw = await get<{ items?: HeldClose[] | null }>('/api/v1/held-closes', { query: { decision: decision || undefined }, signal });
  return raw.items ?? [];
}
export const confirmHeldClose = (id: string) =>
  post<{ id: string; decision: string; closed: number }>(`/api/v1/held-closes/${encodeURIComponent(id)}/confirm`, undefined);
export const discardHeldClose = (id: string) =>
  post<{ id: string; decision: string }>(`/api/v1/held-closes/${encodeURIComponent(id)}/discard`, undefined);

export const getLimits = (signal?: AbortSignal) => get<TenantLimits>('/api/v1/limits', { signal });
export const getRetention = (signal?: AbortSignal) => get<TenantRetention>('/api/v1/retention', { signal });
export const getSettings = (signal?: AbortSignal) => get<TenantSettings>('/api/v1/settings', { signal });

export async function listApplications(signal?: AbortSignal): Promise<AppSummary[]> {
  const raw = await get<{ items?: AppSummary[] | null }>('/api/v1/applications', { signal });
  return raw.items ?? [];
}
export const getApplication = (id: string, signal?: AbortSignal) => get<ApplicationPage>(`/api/v1/applications/${encodeURIComponent(id)}/summary`, { signal });
export const getOverview = (signal?: AbortSignal) => get<Overview>('/api/v1/dashboards/overview', { signal });
export const getTenantCharts = (days: number, signal?: AbortSignal) => get<TenantCharts>('/api/v1/dashboards/charts', { query: { days }, signal });

export async function getNotifications(signal?: AbortSignal): Promise<NotificationList> {
  const raw = await get<{ items?: AppNotification[] | null; unread?: number }>('/api/v1/notifications', { signal });
  return { items: raw.items ?? [], unread: raw.unread ?? 0 };
}
export const markNotificationsRead = () => post<null>('/api/v1/notifications/read', undefined);

export async function listAudit(args: AuditFilter & { cursor?: string; signal?: AbortSignal }): Promise<Page<AuditEntry>> {
  const raw = await get<{ items?: AuditEntry[] | null; next_cursor?: string }>('/api/v1/audit', {
    query: { actor: args.actor || undefined, action: args.action || undefined, cursor: args.cursor, limit: 50 },
    signal: args.signal,
  });
  return { items: raw.items ?? [], nextCursor: raw.next_cursor ?? '' };
}
/** The export is a plain link: the browser downloads it with the session cookie. */
export const auditExportUrl = (format: 'csv' | 'ndjson', f: AuditFilter) => {
  const p = new URLSearchParams({ format });
  if (f.actor) p.set('actor', f.actor);
  if (f.action) p.set('action', f.action);
  return `/api/v1/audit?${p.toString()}`;
};

export async function getMyAccess(signal?: AbortSignal): Promise<MyAccess> {
  const raw = await get<Pick<MyAccess, 'role'> & { [K in keyof Omit<MyAccess, 'role'>]?: MyAccess[K] | null }>('/api/v1/me/access', { signal });
  return {
    role: raw.role, permissions: raw.permissions ?? [], applications: raw.applications ?? {}, application_permissions: raw.application_permissions ?? {},
    hierarchies: raw.hierarchies ?? {}, hierarchy_permissions: raw.hierarchy_permissions ?? {},
  };
}
export const listRoles = (signal?: AbortSignal) => get<RoleCatalogue>('/api/v1/roles', { signal });
export async function listPeople(args: { q?: string; cursor?: string; signal?: AbortSignal }): Promise<Page<Person> & { total: number }> {
  const raw = await get<{ items?: Person[] | null; total?: number; next_cursor?: string }>('/api/v1/people', { query: { q: args.q || undefined, cursor: args.cursor, limit: 50 }, signal: args.signal });
  return { items: raw.items ?? [], total: raw.total ?? 0, nextCursor: raw.next_cursor ?? '' };
}
export async function listVulnerabilities(args: { q?: string; kev?: boolean; cursor?: string; signal?: AbortSignal }): Promise<Page<VulnerabilitySummary> & { total: number }> {
  const raw = await get<{ items: VulnerabilitySummary[]; total: number; next_cursor?: string }>('/api/v1/vulnerabilities', { query: { q: args.q || undefined, kev: args.kev ? 'true' : undefined, cursor: args.cursor }, signal: args.signal });
  return { items: raw.items, total: raw.total, nextCursor: raw.next_cursor ?? '' };
}
export async function getVulnerabilityMatrix(args: { applicationId?: string; q?: string; kev?: boolean; packages?: string[]; limit?: number; signal?: AbortSignal }): Promise<VulnerabilityMatrix> {
  const raw = await get<VulnerabilityMatrix>('/api/v1/vulnerabilities/matrix', {
    query: {
      application_id: args.applicationId || undefined,
      q: args.q || undefined,
      kev: args.kev ? 'true' : undefined,
      package: args.packages,
      limit: args.limit,
    },
    signal: args.signal,
  });
  return { ...raw, points: raw.points ?? [], packages: raw.packages ?? [] };
}
export async function listAssistants(signal?: AbortSignal): Promise<Assistants> {
  const raw = await get<Omit<Assistants, 'items'> & { items?: Assistant[] | null }>('/api/v1/assistants', { signal });
  return { ...raw, items: raw.items ?? [] };
}
export const listSessions = (signal?: AbortSignal) => get<SignIns>('/api/v1/sessions', { signal });
export const endSession = (id: string) => del<null>(`/api/v1/sessions/${encodeURIComponent(id)}`);
export const listTokens = (signal?: AbortSignal) => get<AccessTokens>('/api/v1/tokens', { signal });
export const endToken = (id: string) => del<null>(`/api/v1/tokens/${encodeURIComponent(id)}`);
export const disconnectAssistant = (id: string) => del<null>(`/api/v1/assistants/${encodeURIComponent(id)}`);
export async function listBindings(signal?: AbortSignal): Promise<AccessBinding[]> {
  const raw = await get<{ items?: AccessBinding[] | null }>('/api/v1/access-bindings', { signal });
  return raw.items ?? [];
}
/** Where a role holds: one application, a node of the hierarchy, or the whole tenant. */
export type BindingPlace = { applicationId: string } | { hierarchyPath: string } | { tenantScope: true };
export const createBinding = (b: { subject: string; subjectKind: 'user' | 'group'; idp?: string; role: string } & BindingPlace) => post<AccessBinding>('/api/v1/access-bindings', b);
export async function listHierarchy(signal?: AbortSignal): Promise<HierarchyUnit[]> {
  const raw = await get<{ items?: HierarchyUnit[] | null }>('/api/v1/hierarchy', { signal });
  return raw.items ?? [];
}
export const deleteBinding = (id: string) => del<null>(`/api/v1/access-bindings/${encodeURIComponent(id)}`);

export async function listTaxonomies(signal?: AbortSignal): Promise<Taxonomy[]> {
  const raw = await get<{ items?: Taxonomy[] | null }>('/api/v1/taxonomies', { signal });
  return raw.items ?? [];
}
export async function getTaxonomyStatus(id: string, application: string | undefined, signal?: AbortSignal, at?: string): Promise<TaxonomyStatus> {
  const raw = await get<TaxonomyStatus & { status?: ControlStatus[] | null }>(`/api/v1/taxonomies/${encodeURIComponent(id)}/status`, { query: { application: application || undefined, at: at || undefined }, signal });
  return { ...raw, status: raw.status ?? [] };
}
export const taxonomyCsvUrl = (id: string, application: string | undefined, at?: string) =>
  `/api/v1/taxonomies/${encodeURIComponent(id)}/status?format=csv${application ? `&application=${encodeURIComponent(application)}` : ''}${at ? `&at=${encodeURIComponent(at)}` : ''}`;
/** The days a reading of the framework was kept, newest first (D102). */
export async function getTaxonomyHistory(id: string, signal?: AbortSignal): Promise<string[]> {
  const raw = await get<{ days?: string[] | null }>(`/api/v1/taxonomies/${encodeURIComponent(id)}/history`, { signal });
  return raw.days ?? [];
}
export const attestControl = (framework: string, control: string, body: { status: 'passed' | 'failed'; note: string; evidence_url?: string; expires_at?: string; application_id?: string; owner?: string }) =>
  post<Attestation>(`/api/v1/taxonomies/${encodeURIComponent(framework)}/controls/${encodeURIComponent(control)}/attestations`, body);

// --- Phase 3: Saved Views & Groups (docs/21 §6.1, §6.2) ---
export async function listSavedViews(signal?: AbortSignal): Promise<SavedView[]> {
  const raw = await get<{ views?: SavedView[] | null }>('/api/v1/views', { signal });
  return raw.views ?? [];
}
export const createSavedView = (body: { name: string; query: string; sort?: string; scope?: 'tenant' | 'user' }) =>
  post<SavedView>('/api/v1/views', body);
export const deleteSavedView = (id: string) => del<void>(`/api/v1/views/${encodeURIComponent(id)}`);

export async function listFindingGroups(signal?: AbortSignal): Promise<FindingGroup[]> {
  const raw = await get<{ groups?: FindingGroup[] | null }>('/api/v1/groups', { signal });
  return raw.groups ?? [];
}
export const getFindingGroup = (id: string, signal?: AbortSignal) =>
  get<FindingGroupDetail>(`/api/v1/groups/${encodeURIComponent(id)}`, { signal });
/** The open groups and campaigns that a finding is in. */
export async function listGroupsOfFinding(findingId: string, signal?: AbortSignal): Promise<FindingGroup[]> {
  const raw = await get<{ groups?: FindingGroup[] | null }>(`/api/v1/groups?finding=${encodeURIComponent(findingId)}`, { signal });
  return raw.groups ?? [];
}
export const updateFindingGroup = (id: string, body: Partial<Pick<GroupBody, 'name' | 'description' | 'owner' | 'due_on' | 'contact'>> & { closed?: boolean }) =>
  patch<FindingGroup>(`/api/v1/groups/${encodeURIComponent(id)}`, body);
/** Adds the open findings that match a filter now (D240). */
export const addMatchingToGroup = (id: string, q: string) => post<void>(`/api/v1/groups/${encodeURIComponent(id)}/members`, { q });
export const createFindingGroup = (body: GroupBody) =>
  post<FindingGroup>('/api/v1/groups', body);
/** Reserves the group's one ticket; the server opens it on the tenant's tracker shortly after (D90). */
export const requestGroupTicket = (id: string) =>
  post<{ group_id: string; ticket: { status: string } }>(`/api/v1/groups/${encodeURIComponent(id)}/ticket`, {});
export const deleteFindingGroup = (id: string) => del<void>(`/api/v1/groups/${encodeURIComponent(id)}`);
export const addGroupMembers = (id: string, findingIds: string[]) =>
  post<void>(`/api/v1/groups/${encodeURIComponent(id)}/members`, { finding_ids: findingIds });
export const removeGroupMembers = (id: string, findingIds: string[]) =>
  del<void>(`/api/v1/groups/${encodeURIComponent(id)}/members`, {
    body: { finding_ids: findingIds },
  });

/** Export query findings in CSV, JSON, or OCSF formats (docs/21 §6.3) */
export const findingsExportUrl = (format: 'csv' | 'json' | 'ocsf', q?: string) => {
  const p = new URLSearchParams({ format });
  if (q) p.set('q', q);
  return `/api/v1/findings/export?${p.toString()}`;
};

/** One application's open findings per day and band, new and fixed per day, and the age of what is open (D93). */
export const getApplicationChanges = (id: string, range: { from: string; to: string }, signal?: AbortSignal) =>
  get<ApplicationChanges>(`/api/v1/applications/${encodeURIComponent(id)}/changes`, { query: range, signal });
export const getApplicationCompliance = (id: string, signal?: AbortSignal) => get<AppCompliance>(`/api/v1/applications/${encodeURIComponent(id)}/compliance`, { signal });
export const getApplicationTrend = (id: string, days: number, signal?: AbortSignal) =>
  get<RiskHistory>(`/api/v1/applications/${encodeURIComponent(id)}/trend?days=${days}`, { signal });
export const getApplicationFreshness = (id: string, signal?: AbortSignal) =>
  get<ApplicationFreshness>(`/api/v1/applications/${encodeURIComponent(id)}/freshness`, { signal });
/** The SBOMs of an application, newest first; an empty track means every track (D159). */
export const listApplicationSBOMs = (id: string, track: string, signal?: AbortSignal) =>
  get<SBOMListResponse>(`/api/v1/applications/${encodeURIComponent(id)}/sboms`, { query: track ? { track } : {}, signal });
/** What changed between two SBOMs of an application, by purl_base (D159). */
export const getApplicationSBOMDiff = (id: string, from: string, to: string, signal?: AbortSignal) =>
  get<SBOMDiff>(`/api/v1/applications/${encodeURIComponent(id)}/sboms/diff`, { query: { from, to }, signal });
/** First seen, last seen and the versions over time of one package in an application (D159). */
export const getComponentHistory = (id: string, purlBase: string, signal?: AbortSignal) =>
  get<ComponentHistory>(`/api/v1/applications/${encodeURIComponent(id)}/components/history`, { query: { purl_base: purlBase }, signal });
export async function getApplicationSources(id: string, signal?: AbortSignal): Promise<ApplicationScanSource[]> {
  const raw = await get<ApplicationScanSourcesResponse>(`/api/v1/applications/${encodeURIComponent(id)}/sources`, { signal });
  return raw.sources ?? [];
}

/** The CODEOWNERS file of an application, as Rampart reads it (D186). */
export const getApplicationCodeowners = (id: string, signal?: AbortSignal) => get<Codeowners>(`/api/v1/applications/${encodeURIComponent(id)}/codeowners`, { signal });
/** Whether that file assigns the findings, and the team a person chose for the application (D264). */
export const getApplicationOwnership = (id: string, signal?: AbortSignal) => get<Ownership>(`/api/v1/applications/${encodeURIComponent(id)}/ownership`, { signal });
export const updateApplicationOwnership = (id: string, body: Partial<Pick<Ownership, 'from_codeowners' | 'assigned_team'>>) =>
  patch<Ownership>(`/api/v1/applications/${encodeURIComponent(id)}/ownership`, body);
/** The names of the teams in use, those with the most open findings first. */
export const listTeams = async (signal?: AbortSignal): Promise<TeamCount[]> => (await get<{ teams: TeamCount[] }>('/api/v1/teams', { signal })).teams ?? [];
/** Its team, on-call and Backstage entity (D176, D193). */
export const getApplicationCatalogInfo = (id: string, signal?: AbortSignal) => get<CatalogInfo>(`/api/v1/applications/${encodeURIComponent(id)}/catalog-info`, { signal });

/** The releases of an application, the latest first, and the tag patterns that make one (D173). */
export async function listApplicationReleases(id: string, signal?: AbortSignal): Promise<ApplicationReleases> {
  const raw = await get<Partial<ApplicationReleases>>(`/api/v1/applications/${encodeURIComponent(id)}/releases`, { signal });
  return { patterns: raw.patterns ?? [], releases: raw.releases ?? [] };
}

export async function listApplicationProvenance(id: string, signal?: AbortSignal): Promise<ProvenanceList> {
  const raw = await get<ProvenanceList>(`/api/v1/applications/${encodeURIComponent(id)}/provenance`, { signal });
  return { items: raw.items ?? [], configured: !!raw.configured, issuers: raw.issuers ?? [] };
}

const running = (raw: Partial<RunningImages>): RunningImages => ({ items: raw.items ?? [], configured: !!raw.configured, more: !!raw.more });

/** What runs of an application in the cluster, with the build each image comes from (D238). */
export async function listApplicationRunning(id: string, signal?: AbortSignal): Promise<RunningImages> {
  return running(await get<Partial<RunningImages>>(`/api/v1/applications/${encodeURIComponent(id)}/running`, { signal }));
}

/** Where the image of a finding runs, or what was built from its repository (D238). */
export async function listFindingRunning(id: string, signal?: AbortSignal): Promise<RunningImages> {
  return running(await get<Partial<RunningImages>>(`/api/v1/findings/${encodeURIComponent(id)}/running`, { signal }));
}

/** The bundle as it was verified, for an auditor to verify again. */
export function provenanceBundleUrl(appId: string, id: string): string {
  return `/api/v1/applications/${encodeURIComponent(appId)}/provenance/${encodeURIComponent(id)}/bundle`;
}

// --- Parsers Catalogue (docs/19 §2, docs/13 §9) ---
export async function listParsers(signal?: AbortSignal): Promise<ParserDescriptor[]> {
  const raw = await get<{ parsers?: ParserDescriptor[] | null }>('/api/v1/parsers', { signal });
  return raw.parsers ?? [];
}

// --- Analyzers: the services and the matcher that look for vulnerabilities in an SBOM (docs/16 D143) ---
export async function listAnalyzers(signal?: AbortSignal): Promise<AnalyzerItem[]> {
  const raw = await get<{ analyzers?: AnalyzerItem[] | null }>('/api/v1/analyzers', { signal });
  return raw.analyzers ?? [];
}

/** What one analyzer did lately, newest first. */
export async function listAnalyzerEvents(ref: AnalyzerRef, signal?: AbortSignal): Promise<AnalyzerEvent[]> {
  const raw = await get<{ events?: AnalyzerEvent[] | null }>('/api/v1/analyzers/events', {
    query: { kind: ref.kind, scope: ref.scope, namespace: ref.namespace, name: ref.name, limit: 20 },
    signal,
  });
  return raw.events ?? [];
}

/** Asks one analyzer whether it works (administrator). The answer is also recorded as an event. */
export const testAnalyzer = (ref: AnalyzerRef) =>
  post<AnalyzerTestResult>('/api/v1/analyzers/test', { kind: ref.kind, scope: ref.scope, namespace: ref.namespace ?? '', name: ref.name });

/** Asks one analyzer to analyse the newest SBOM of every application (administrator). The analyses run in the background. */
export const analyzeWithAnalyzer = (ref: AnalyzerRef) =>
  post<AnalyzeResponse>('/api/v1/analyzers/analyze', { kind: ref.kind, scope: ref.scope, namespace: ref.namespace ?? '', name: ref.name });

/** Analyses the newest SBOM of one asset with every analyzer again; the server allows it once in five minutes. */
export const analyzeAsset = (assetId: string) => post<AnalyzeResponse>(`/api/v1/assets/${encodeURIComponent(assetId)}/analyze`, {});

/** Sends a renewal ticket that gave up back to the outbox (administrator). */
export const retryAttestationTicket = (attestationId: string) => post<void>(`/api/v1/attestation-tickets/${encodeURIComponent(attestationId)}/retry`, {});

/** The version of the program and what decides a score, from the policy in force. */
export const getScoring = (signal?: AbortSignal) => get<ScoringResponse>('/api/v1/scoring', { signal });
/** Changes what the score knows about an application; 409 when an Application resource owns it. */
export const updateApplicationContext = (id: string, body: ApplicationContextUpdate) =>
  patch<unknown>(`/api/v1/applications/${encodeURIComponent(id)}`, body);

/** The licence groups the tenant sees (ClusterLicenseGroup and its own LicenseGroup, D158). Empty when none is installed. */
export async function listLicenseGroups(signal?: AbortSignal): Promise<LicenseGroupList> {
  const raw = await get<Partial<LicenseGroupList>>('/api/v1/license-groups', { signal });
  return { items: raw.items ?? [], total: raw.total ?? 0, spdx_list_version: raw.spdx_list_version ?? '' };
}

/** The SPDX licence list as the spdxLicenses feed read it: what the OSI and the FSF say of each licence (D204). */
export async function listSPDXLicenses(signal?: AbortSignal): Promise<SPDXLicenseList> {
  const raw = await get<Partial<SPDXLicenseList>>('/api/v1/licenses', { signal });
  return { items: raw.items ?? [], list_version: raw.list_version ?? '', released_at: raw.released_at ?? null };
}

// --- External Ticketing Containers & Queue (docs/49) ---
export async function listTrackers(signal?: AbortSignal): Promise<TrackerContainerItem[]> {
  const raw = await get<{ items?: TrackerContainerItem[] | null }>('/api/v1/trackers', { signal });
  return raw.items ?? [];
}

export async function listTrackerEvents(ref: TrackerRefKey, signal?: AbortSignal): Promise<TrackerEvent[]> {
  const raw = await get<{ events?: TrackerEvent[] | null }>('/api/v1/trackers/events', {
    query: { scope: ref.scope, namespace: ref.namespace ?? '', name: ref.name, limit: 20 },
    signal,
  });
  return raw.events ?? [];
}

export const testTracker = (ref: TrackerRefKey) =>
  post<TrackerTestResult>('/api/v1/trackers/test', { scope: ref.scope, namespace: ref.namespace ?? '', name: ref.name });

export async function listTickets(signal?: AbortSignal): Promise<TicketQueueResponse> {
  const raw = await get<Partial<TicketQueueResponse>>('/api/v1/tickets', { signal });
  return {
    tickets: raw.tickets ?? [],
    outbox: raw.outbox ?? [],
    configured: Boolean(raw.configured),
  };
}

export const getFindingTickets = (findingId: string, signal?: AbortSignal) => get<FindingTickets>(`/api/v1/findings/${encodeURIComponent(findingId)}/tickets`, { signal });

/** Ask for the tickets of findings, whatever the policy of the tracker says about them (D291). */
export const askForTickets = (body: { ids: string[] } | { q: string }) => post<AskedTickets>('/api/v1/tickets', body);

/** Link a ticket that is on the platform, by its key, number or address, to findings (D292). */
export const linkTicket = (body: { ticket: string } & ({ ids: string[] } | { q: string })) => post<LinkedTicket>('/api/v1/tickets/link', body);
const ticketPath = (id: string, what: string) => `/api/v1/tickets/${encodeURIComponent(id)}/${what}`;
export const unlinkTicket = (id: string, finding: string) => post<void>(ticketPath(id, 'unlink'), { finding });
export const commentTicket = (id: string, text: string) => post<void>(ticketPath(id, 'comment'), { text });
/** Give a ticket to a member on its platform. An empty address gives it to nobody. */
export const assignTicket = (id: string, email: string) => post<{ assigned: boolean; name?: string }>(ticketPath(id, 'assign'), { email });

export const retryTicket = (findingId: string) =>
  post<void>(`/api/v1/tickets/${encodeURIComponent(findingId)}/retry`, {});

export const listTicketTrackers = (signal?: AbortSignal) =>
  get<{ items?: TicketTrackerItem[] | null; states?: TrackerState[] | null }>('/api/v1/ticket-trackers', { signal }).then((r) => ({ items: r.items ?? [], states: r.states ?? [] }));

/** The tracker, and what was given up, is tried again in the next pass. */
export const retryTicketTracker = (connector: string) => post<void>('/api/v1/ticket-trackers/retry', { connector });

/** Tickets that were left behind before Rampart followed them: follow them from now on, or leave them as they are. */
export const decideHeldTickets = (connector: string, follow: boolean) => post<{ tickets: number }>('/api/v1/ticket-trackers/held', { connector, follow });

// --- The screen of a tracker (D282) ---
const trackerPath = (name: string, what: string) => `/api/v1/ticket-trackers/${encodeURIComponent(name)}/${what}`;
export const getTrackerScreen = (name: string, signal?: AbortSignal) => get<TrackerScreen>(trackerPath(name, 'screen'), { signal });
/** What can be chosen on the platform, asked live. */
export const lookupTrackerChoices = (name: string, kind: string, search: string, signal?: AbortSignal) =>
  get<{ choices: TrackerChoice[]; more: boolean }>(trackerPath(name, 'lookup'), { query: { kind, search: search || undefined }, signal });
/** What the platform has for up to 25 values. It changes nothing. */
export const suggestTrackerChoices = (name: string, kind: MappingKind, values: string[]) =>
  post<{ items: TrackerSuggestion[] }>(trackerPath(name, 'suggestions'), { kind, values }).then((r) => r.items);
/** `target` null takes the choice back, and empty chooses none. */
export const setTrackerMapping = (name: string, m: { kind: MappingKind; source: string; target: string | null; target_name?: string }) =>
  put<void>(trackerPath(name, 'mappings'), m);
export const previewTicket = (name: string, findingId: string) => post<TicketPreview>(trackerPath(name, 'preview'), { finding_id: findingId });
/** A page that only this container has, as it is now. */
export const getTrackerPage = (name: string, page: string, signal?: AbortSignal) =>
  get<PageContent>(`/api/v1/ticket-trackers/${encodeURIComponent(name)}/pages/${encodeURIComponent(page)}`, { signal });
export const pressTrackerAction = (name: string, page: string, action: string, body: { row?: string; values: Record<string, string> }) =>
  post<PageResult>(`/api/v1/ticket-trackers/${encodeURIComponent(name)}/pages/${encodeURIComponent(page)}/actions/${encodeURIComponent(action)}`, body);
export const sendTestTicket = (name: string, findingId: string) => post<TestTicket>(trackerPath(name, 'test-ticket'), { finding_id: findingId });

/** Connectors as resources (D82), each with the catalogue's kind (docs/50). No fallback list: what is shown exists. */
export const listConnectors = (signal?: AbortSignal) =>
  get<{ items?: ConnectorSummary[] | null }>('/api/v1/connectors', { signal }).then((r) => r.items ?? []);

/** Installed packages (D94). An older server wrote Go nil slices as null; they are read as empty lists. */
export const listIntegrationPackages = (signal?: AbortSignal) =>
  get<{ items?: IntegrationPackageItem[] | null }>('/api/v1/integration-packages', { signal }).then((r) =>
    (r.items ?? []).map((p) => ({ ...p, egress: p.egress ?? [], secrets: p.secrets ?? [], config: p.config ?? [], used_by: p.used_by ?? [] })),
  );

export async function listRegistries(signal?: AbortSignal): Promise<{ items: PackageRegistryItem[]; configured: boolean }> {
  const raw = await get<{ items?: PackageRegistryItem[] | null; configured?: boolean }>('/api/v1/registries', { signal });
  return { items: raw.items ?? [], configured: Boolean(raw.configured) };
}

export async function listClusterSources(signal?: AbortSignal): Promise<{ items: ClusterSourceItem[]; configured: boolean }> {
  const raw = await get<{ items?: ClusterSourceItem[] | null; configured?: boolean }>('/api/v1/cluster-sources', { signal });
  return { items: raw.items ?? [], configured: Boolean(raw.configured) };
}

export const listReportIngests = (signal?: AbortSignal) =>
  get<{ items?: ReportIngestItem[] | null }>('/api/v1/report-ingests', { signal }).then((r) => r.items ?? []);

export async function listExceptions(signal?: AbortSignal): Promise<{ items: ExceptionItem[]; configured: boolean }> {
  const raw = await get<{ items?: ExceptionItem[] | null; configured?: boolean }>('/api/v1/exceptions', { signal });
  return { items: raw.items ?? [], configured: Boolean(raw.configured) };
}

/** The scheduled reports and what they made (D241). */
export async function listReports(signal?: AbortSignal): Promise<Reports> {
  const raw = await get<Partial<Reports>>('/api/v1/reports', { signal });
  return { schedules: raw.schedules ?? [], items: raw.items ?? [] };
}
export const reportHref = (id: string) => `/api/v1/reports/${encodeURIComponent(id)}/pdf`;
export const newReportHref = (days: number, application?: string) =>
  `/api/v1/reports/pdf?days=${days}${application ? `&application=${encodeURIComponent(application)}` : ''}`;

/** What makes one issue of what several tools report (D237). */
export async function listDedupPolicies(signal?: AbortSignal): Promise<DedupPolicies> {
  const raw = await get<Partial<DedupPolicies>>('/api/v1/dedup-policies', { signal });
  return { items: raw.items ?? [], configured: Boolean(raw.configured), set_aside: raw.set_aside ?? 0 };
}

export async function listAutomationPolicies(signal?: AbortSignal): Promise<{ items: AutomationPolicyItem[]; configured: boolean }> {
  const raw = await get<{ items?: AutomationPolicyItem[] | null; configured?: boolean }>('/api/v1/automation-policies', { signal });
  return { items: raw.items ?? [], configured: Boolean(raw.configured) };
}

/** The findings one policy matched, newest first. */
export async function listAutomationMatches(args: { policy: string; cursor?: string; signal?: AbortSignal }): Promise<Page<AutomationMatch>> {
  const raw = await get<{ items?: AutomationMatch[] | null; next_cursor?: string }>('/api/v1/automation-policies/matches', {
    query: { policy: args.policy, cursor: args.cursor },
    signal: args.signal,
  });
  return { items: raw.items ?? [], nextCursor: raw.next_cursor ?? '' };
}

export async function listComponentPolicies(signal?: AbortSignal): Promise<{ items: ComponentPolicyItem[]; configured: boolean }> {
  const raw = await get<{ items?: ComponentPolicyItem[] | null; configured?: boolean }>('/api/v1/component-policies', { signal });
  return { items: raw.items ?? [], configured: Boolean(raw.configured) };
}

export async function listSnapshots(appId?: string, limit = 30, signal?: AbortSignal): Promise<{ items: TenantSnapshotItem[]; configured: boolean }> {
  const query: Record<string, string | number> = { limit };
  if (appId) query.application_id = appId;
  const raw = await get<{ items?: TenantSnapshotItem[] | null; configured?: boolean }>('/api/v1/snapshots', { query, signal });
  return { items: raw.items ?? [], configured: Boolean(raw.configured) };
}

export async function listTenantCoverage(days = 30, signal?: AbortSignal): Promise<TenantCoverageResponse> {
  const raw = await get<Partial<TenantCoverageResponse>>('/api/v1/coverage', { query: { days }, signal });
  return {
    window_days: raw.window_days ?? days,
    required: raw.required ?? ['sast', 'sca', 'secret', 'container'],
    items: raw.items ?? [],
  };
}

export async function listIdentityProviders(signal?: AbortSignal): Promise<{ items: IdentityProviderSummary[]; configured: boolean }> {
  const raw = await get<{ items?: IdentityProviderSummary[] | null; configured?: boolean }>('/api/v1/identity-providers', { signal });
  return { items: raw.items ?? [], configured: Boolean(raw.configured) };
}
