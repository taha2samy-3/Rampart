/**
 * Hand-written from the Go structs (internal/query/api.go, internal/domain,
 * internal/risk). Replace with openapi-typescript output once
 * /api/v1/openapi.json exists; the endpoint functions in endpoints.ts are the
 * only callers, so the swap stays inside api/.
 */
export interface Problem {
  type: string;
  title: string;
  status: number;
  detail?: string;
  request_id?: string;
  /** field-level errors, when the backend sends them */
  errors?: { field: string; message: string }[];
}

export interface LoginMethod {
  id: string;
  name: string;
  type: string;
}
export interface UiConfig {
  product: string;
  version: string;
  features: string[];
  login: { methods: LoginMethod[] };
  locale: { default: string };
  supportUrl: string;
}

export interface SessionUser {
  id: string;
  email: string;
  name: string;
}
export interface TenantRef {
  id: string;
  slug: string;
  name: string;
}
export interface Session {
  user: SessionUser;
  tenant: TenantRef;
  csrfToken: string;
  expiresAt: string;
}
export type Role = 'viewer' | 'triager' | 'maintainer' | 'owner' | 'admin';
export interface Permissions {
  role: Role;
  scopes: string[];
  /** what the role on the tenant allows, by name */
  permissions?: string[];
}

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'unknown';
export type FindingState =
  | 'open'
  | 'under_investigation'
  | 'affected'
  | 'not_affected'
  | 'fixed'
  | 'risk_accepted'
  | 'out_of_scope'
  | 'duplicate';

/**
 * Where a finding is, flat, as the screens read it (lib/location.ts makes it from the answer of the server, which nests it
 * by kind). Which fields are set depends on what the scanner knows: a code scanner gives a file and lines, a dependency
 * scanner a package, a web scanner an address, an infrastructure scanner a resource, a container scanner an image.
 */
export interface FindingLocation {
  file_path?: string;
  start_line?: number;
  end_line?: number;
  start_column?: number;
  end_column?: number;
  logical_location?: string;
  snippet?: string;
  purl?: string;
  component_name?: string;
  installed_version?: string;
  fixed_version?: string;
  manifest_path?: string;
  dependency_path?: string[];
  url?: string;
  method?: string;
  param?: string;
  resource_address?: string;
  resource_key?: string;
  resource_type?: string;
  image?: string;
}
export interface Finding {
  id: string;
  asset_id?: string;
  application_id?: string;
  category?: string;
  rule_scanner_family?: string;
  rule_id?: string;
  title: string;
  description?: string;
  vulnerability_id?: string | null;
  cwes?: number[];
  cvss_vector?: string;
  /** As the server sends it (nested by kind) or flat; read it with locationOf. */
  location?: unknown;
  tool_severity?: string;
  secret_verified?: boolean;
  severity: Severity;
  risk_score: number;
  state: FindingState;
  detection?: 'present' | 'absent';
  first_seen: string;
  last_seen?: string;
  occurrence_count?: number;
  /** Set while its deadline does not run: the risk is accepted (docs/06 section 4). */
  sla_paused_at?: string;
  /** How many times it came back after it was fixed. */
  reopened_count?: number;
  /** For If-Match: a decision applies only to the version the analyst saw (docs/16 D38). */
  version?: number;
  state_reason?: string;
  justification?: string;
  impact_statement?: string;
  duplicate_of_id?: string;
  /** `aside`: a dedup policy made it a duplicate of another tool's finding. `apart`: a person took it out again (D237). */
  cross_tool?: string;
  tags?: string[];
  risk_acceptance_id?: string;
  /** The member who works on it (D59). */
  owner?: string;
  /** Who set the owner: the application's CODEOWNERS file, or a person (D186). */
  owner_source?: 'codeowners' | 'manual';
  /** The team that answers for it, by name, and where the name comes from (D264). */
  team?: string;
  team_source?: 'codeowners' | 'application' | 'manual';
  /** The code owners of the finding's file, as the application's CODEOWNERS names them (D186). */
  codeowners?: string[];
  severity_override_reason?: string;
}
export interface RiskFactor {
  name: string;
  points: number;
  reason: string;
  /** Places the factor in the score bar: severity, threat, context, or reduction (D62). */
  group?: 'severity' | 'threat' | 'context' | 'reduction';
}
export interface ScoreBreakdown {
  base_severity: Severity;
  base_points: number;
  factors: RiskFactor[] | null;
  total_score: number;
  band: Severity;
  has_kev?: boolean;
  epss_score?: number;
  /** Factors of the policy whose condition failed on this finding: they counted as not met (D62). */
  errors?: string[] | null;
  /** What the decision table of the SLA policy says (D239). Absent: there is no table, or none of its rows holds. */
  decision?: Decision | null;
}

/** When to act on a finding, such as an SSVC decision. */
export interface Decision {
  name: string;
  title?: string;
  reason?: string;
  /** How long it may stay open; absent: the matrix says it. */
  days?: number;
  no_deadline?: boolean;
}

/** What the tenant's package registries say of a finding's package (D263). */
export interface PackageVersions {
  /** The registry ecosystem; absent when there is no registry to ask, as for the packages of a distribution. */
  ecosystem?: string;
  latest_version?: string;
  latest_commit?: string;
  latest_published_at?: string;
  latest_registry?: string;
  latest_error?: string;
  /** current, major, minor, patch or behind; absent when the versions cannot be compared. */
  outdated?: string;
  /** Resolved tag and compare status for pinned GitHub Actions commit SHAs. */
  installed_tag?: string;
  compare_status?: string;
  behind_by?: number;
}

export interface FindingRow {
  finding: Finding;
  risk: ScoreBreakdown;
  sla_due_date?: string | null;
  /** Absent when the finding names no package. */
  package?: PackageVersions;
}

/** The answer of PATCH /api/v1/findings/{id}: the finding as stored, and the members its note mentioned and notified (D188). */
export type TriageResult = FindingRow & { mentioned?: string[] };

export interface FindingDetail extends FindingRow {
  reported_by?: Reporter[];
  also_reported_by?: CorrelatedRef[];
  occurrences?: Occurrence[];
}

export interface Occurrence {
  id: string;
  tenant_id: string;
  finding_id: string;
  ingest_run_id: string;
  scan_source_id: string;
  asset_id: string;
  track: string;
  occurrence_key: string;
  scanner_family: string;
  scanner_name: string;
  scanner_version?: string;
  tool_record_id?: string;
  location?: unknown;
  tool_severity?: string;
  normalized?: Record<string, unknown> | null;
  raw?: Record<string, unknown> | string | null;
  present: boolean;
  seen_count: number;
  first_seen: string;
  last_seen: string;
}

/** Normalised list page (doc 11 shape; the backend spelling is accepted too). */
export interface Page<T> {
  items: T[];
  nextCursor: string;
  total?: number;
  /** There are more than `total`: the server stops counting at 10,000 (docs/16 D219). */
  totalMore?: boolean;
}

export type RunStatus =
  | 'queued' | 'parsing' | 'merging' | 'enriching' | 'scoring'
  | 'completed' | 'completed_with_errors' | 'failed' | 'stale';

/** How the CI gate decided a build (internal/domain/gate.go). */
export type GateOutcome = 'passed' | 'blocked' | 'run_failed' | 'not_read' | 'timed_out';

/** A finding that refused a build, as it was then. `finding_id` is there when it is in the inventory now. */
export interface GateBlocking {
  key: string;
  title?: string;
  severity: string;
  path?: string;
  run: string;
  policy?: string;
  reason?: string;
  finding_id?: string;
}

/** One stored answer of the CI gate (D266). */
export interface GateVerdict {
  id: string;
  scan_source_id: string;
  commit?: string;
  image_digest?: string;
  repository?: string;
  branch?: string;
  pipeline_url?: string;
  applications: { id: string; name: string }[];
  runs: string[];
  expected: string[];
  fail_on: string;
  outcome: GateOutcome;
  reasons: string[];
  new: number;
  fixed: number;
  existing: number;
  blocking_count: number;
  blocking: GateBlocking[];
  asked: number;
  created_at: string;
  asked_at: string;
}

/** One ingest run (internal/query/runs.go RunView, internal/domain IngestRun). */
export interface RunRow {
  id: string;
  status: RunStatus;
  created_at: string;
  finished_at?: string;
  application_id?: string;
  scanner_family: string;
  scanner_version?: string;
  /** When the tool itself ran; a year 1 when the report does not say. */
  scan_finished?: string;
  format: string;
  track: string;
  /** A stable code when the run failed, for example sha256_mismatch. */
  error?: string;
  /** The raw report can be downloaded by a maintainer. */
  has_report?: boolean;
  /** When retention removed the raw report (docs/16 D53). */
  report_purged_at?: string;
  /** The report named at least one secret, so its raw report is kept for a shorter time. */
  holds_secrets?: boolean;
  /** The first records the run could not read, and where they are (the single-run GET only). */
  record_error_list?: { where: string; message: string }[];
  stats: {
    parsed: number; created: number; updated: number; untouched: number;
    reactivated: number; closed: number; record_errors: number; weak_fingerprints: number;
    /** Records below the minimum severity of the source or the token: they opened nothing. */
    skipped_min_severity?: number;
    /** Statements of a VEX document that were taken over, and that were not. */
    vex_applied?: number;
    vex_skipped?: number;
  };
  context: {
    repository?: string; branch?: string; commit?: string; image_ref?: string; image_digest?: string;
    /** The machine the report is about, instead of a repository or an image (D207). */
    hostname?: string;
    environment?: string; version?: string; build_id?: string; pipeline_url?: string;
    /** The server read the report in a cluster (D236): the object it is about, and the resource it was read from. */
    cluster_report?: { workload: { cluster: string; namespace?: string; apiVersion: string; kind: string; name: string }; resource: string };
  };
  /** The tools in the report. */
  scanners: string[];
  /** From an untracked ref: it never changed the inventory (docs/16 D10). */
  ephemeral: boolean;
}

/** One entry of a finding's timeline (internal/domain FindingEvent). */
export interface FindingEvent {
  id: string;
  at: string;
  actor: string;
  type: string;
  from?: unknown;
  to?: unknown;
  note?: string;
}

/** The body of PATCH /api/v1/findings/{id} (docs/11). */
export interface TriageBody {
  state?: FindingState;
  justification?: string;
  impactStatement?: string;
  duplicateOf?: string;
  note?: string;
  /** An override; severityReason is then required (docs/16 D38). */
  severity?: Severity;
  severityReason?: string;
  /** Replaces every tag. In bulk use addTags and removeTags, which keep each finding's own (D59). */
  tags?: string[];
  addTags?: string[];
  removeTags?: string[];
  /** The e-mail of a member of the tenant; "" clears it (D59). */
  owner?: string;
  /** The name of a team; "" says that no team has it (D264). */
  team?: string;
}

/** A file that supports a risk acceptance (docs/16 D60). */
export interface Proof {
  id: string;
  name: string;
  content_type: string;
  size_bytes: number;
  uploaded_by: string;
  uploaded_at: string;
}

/** POST /api/v1/findings/bulk: exactly one of ids and q (docs/16 D38). */
export interface BulkBody {
  ids?: string[];
  q?: string;
  patch: TriageBody;
}
export interface BulkResult {
  matched: number;
  updated: number;
  unchanged: number;
  failed: { id: string; error: string }[] | null;
}

export type AcceptanceStatus = 'pending' | 'approved' | 'rejected' | 'expired' | 'revoked';

/** internal/domain RiskAcceptance (docs/16 D39). */
export interface RiskAcceptance {
  id: string;
  status: AcceptanceStatus;
  justification: string;
  impact_statement?: string;
  owner: string;
  requester: string;
  approver?: string;
  expires_at: string;
  on_expiry: 'reactivate' | 'notify_only';
  decision_note?: string;
  created_at: string;
  decided_at?: string;
  finding_ids: string[];
  /** The Exception it comes from, <namespace>/<name>. Absent for one that a person asked for (D231). */
  exception_ref?: string;
}
export interface AcceptanceOutcome {
  acceptance: RiskAcceptance;
  applied: number;
  skipped: { finding_id: string; reason: string }[];
}
/** What the tenant may upload (docs/16 D233). `set_by` says whose limit is in force. */
export interface TenantLimits {
  uploads_per_hour: { limit: number; used: number; set_by: 'platform' | 'tenant'; resets_at: string };
  report_bytes: { limit: number; set_by: 'platform' | 'tenant' };
  requests_per_second: number;
}
export type RetentionField =
  | 'resolvedFindingsDays' | 'occurrencesDays' | 'rawReportsDays' | 'secretReportsDays' | 'runResultsDays'
  | 'sboms.maxAgeDays' | 'sboms.keepPerTrack' | 'eventsDays' | 'auditDays';
/** How long the data of the tenant is kept (docs/16 D244). A value of 0 keeps for ever. */
export interface TenantRetention {
  enabled: boolean;
  /** why nothing is deleted although retention is on */
  stopped?: string;
  periods: { name: RetentionField; value: number; set_by: 'configuration' | 'cluster' | 'tenant' }[];
  resources: string[];
  problems: { resource: string; error: string }[];
}
/** A unit of the organisation with what is under it. */
export interface HierarchyUnit {
  id: string;
  parent_id?: string;
  name: string;
  path: string;
  tags?: string[];
  /** the HierarchyNode that declares it; absent when an application named the path */
  resource?: string;
  app_count: number;
  children_count: number;
  open: Record<OpenBand, number>;
  risk_score: number;
  sla_breached: number;
}
export interface TenantSettings {
  riskAcceptanceApproval: boolean;
  riskAcceptanceMaxDays: number;
}
export interface AcceptanceBody {
  findingIds: string[];
  justification: string;
  impactStatement?: string;
  owner?: string;
  expiresAt: string;
  onExpiry?: 'reactivate' | 'notify_only';
}

export type OpenBand = 'critical' | 'high' | 'medium' | 'low';

/** internal/domain AppSummary: an application seen through its active findings. */
/** A tag of the application's repository that matched spec.releases.tags (D173). */
export interface ApplicationRelease {
  tag: string;
  commit?: string;
  ingestRunId: string;
  firstSeen: string;
  lastSeen: string;
  latest: boolean;
  sbomId?: string;
}

/** GET /applications/{id}/codeowners: the file CI sent and how Rampart reads it (D186). */
export interface Codeowners {
  /** Empty when no file was sent. */
  content: string;
  updated_by?: string;
  updated_at?: string;
  /** A rule without owners takes the ownership away from what it matches. */
  rules: { line: number; pattern: string; owners: string[] }[];
  /** The lines GitHub would skip too. */
  invalid_lines: number[];
}

/** GET and PATCH /applications/{id}/ownership: who assigns its findings (D264). */
export interface Ownership {
  /** The CODEOWNERS file assigns them; the default. */
  from_codeowners: boolean;
  /** The team a person chose for the application; empty when nobody did. */
  assigned_team: string;
  updated_by?: string;
  updated_at?: string;
  /** PATCH only. */
  applied?: { findings: number; changed: number };
}

/** GET /teams: a team somebody or something named, and its open findings. */
export interface TeamCount { name: string; open: number }

export interface CatalogEntity {
  ref: string;
  kind: string;
  name: string;
  owner: string;
  type?: string;
  lifecycle?: string;
  system?: string;
}

/** GET /applications/{id}/catalog-info: the Backstage entity, and the team, on-call and labels of the application (D176, D193). */
export interface CatalogInfo {
  content: string;
  entity?: CatalogEntity;
  /** Every owned entity of the file. */
  entities: CatalogEntity[];
  team?: string;
  team_source?: string;
  on_call?: string;
  labels?: Record<string, string>;
  updated_by?: string;
  updated_at?: string;
}

export interface ApplicationReleases {
  patterns: string[];
  releases: ApplicationRelease[];
}

export interface AppSummary {
  id: string;
  slug: string;
  name: string;
  /** the tag of the latest release; absent when there is none */
  version?: string;
  tags?: string[];
  business_criticality: string;
  internet_facing: boolean;
  type?: string;
  repository?: string;
  branch?: string;
  hostname?: string;
  environment?: string;
  open: Record<OpenBand, number>;
  risk_score: number;
  exposure_count: number;
  sla_breached: number;
  last_scan?: string;
}
export interface SlaStanding {
  within: number;
  late: number;
  breached: number;
  adherence?: number;
}
export interface CoverageRow {
  asset_id: string;
  asset: string;
  scanner: string;
  last_scan: string;
}
export interface TopFinding {
  id: string;
  title: string;
  band: string;
  risk_score: number;
  state: string;
  sla_due_date?: string;
  vulnerability_id?: string | null;
  rule_id?: string;
}
/** What the score reads about an application (D136). */
export interface ApplicationContext {
  business_criticality: 'critical' | 'high' | 'medium' | 'low';
  internet_facing: boolean;
  data_classification: string[];
  compensating_controls: string[];
  lifecycle: 'planning' | 'development' | 'production' | 'deprecated';
  /** What the application is: "repo" (one branch of one repository), "machine" (one host) or empty (repository-wide). */
  type?: 'repo' | 'machine' | '';
  repository?: string;
  branch?: string;
  hostname?: string;
  /** Where it runs; empty when nobody said, and the score then gives it no environment points. */
  environment: '' | 'production' | 'staging' | 'test' | 'development';
  /** "crd": an Application resource owns it and it is read only here; "ui" or "none": it can be changed here. */
  managed_by: 'crd' | 'ui' | 'none' | '';
  /** Dynamic context attributes (e.g. has_vpn, network_tier) evaluated by custom risk policies. */
  attributes?: Record<string, unknown>;
}
export type ApplicationContextUpdate = Partial<Pick<ApplicationContext, 'business_criticality' | 'internet_facing' | 'data_classification' | 'compensating_controls' | 'lifecycle' | 'environment'>>;

/** One factor of the risk policy in force (GET /api/v1/scoring). */
export interface ScoringFactor {
  name: string;
  when: string;
  points: number;
  reason?: string;
  group?: 'severity' | 'threat' | 'context' | 'reduction' | (string & {});
}
export interface ScoringResponse {
  product: string;
  version: string;
  customised: boolean;
  risk: { base: Record<string, number>; bands: Record<string, number>; factors: ScoringFactor[] };
  sla: { matrix: Record<string, Record<string, number>>; kevDueDate: boolean; maxDays: number; startFrom: string; restartOnReactivation: boolean; pauseDuringRiskAcceptance: boolean;
    decisions?: { when?: string; table: { name: string; title?: string; when: string; days?: number; noDeadline?: boolean; reason?: string }[] } | null };
  /** What an application can say about itself; the screens build their choices from these. */
  environments: string[];
  application_types: string[];
}

export interface FreshnessFeed {
  name: string;
  display_name: string;
  last_sync?: string;
  status: 'success' | 'syncing' | 'queued' | 'idle' | 'error' | 'disabled';
  error?: string;
}

export interface FreshnessAnalyzer {
  name: string;
  kind: 'external' | 'sbom';
  scope?: string;
  state: 'completed' | 'failed' | 'pending' | 'running' | 'timed_out' | 'cancelled' | 'not_applicable' | 'not_analysed' | 'no_data';
  last_analysed_at?: string;
  findings: number;
  created: number;
  closed: number;
  error?: string;
  in_progress_since?: string;
}

export interface FreshnessSBOM {
  at: string;
  components: number;
}

export interface ApplicationFreshness {
  feeds: FreshnessFeed[];
  analyzers: FreshnessAnalyzer[];
  sbom?: FreshnessSBOM;
  rescored_at?: string;
}

/** One stored SBOM of an application (GET /applications/{id}/sboms, docs/54 W4, D159). */
export interface SBOMSummary {
  id: string;
  asset_id: string;
  asset: string;
  track: string;
  created_at: string;
  ingest_run_id: string | null;
  format: string;
  spec_version: string;
  component_count: number;
  /** the newest SBOM of its asset and track: the one analysed, never removed by retention */
  newest: boolean;
}

export interface SBOMListResponse {
  application: string;
  track: string;
  items: SBOMSummary[];
  tracks: string[];
  truncated: boolean;
}

export interface DiffComponent {
  purl_base: string;
  name: string;
  versions: string[];
  licenses: string[];
}

export interface ComponentChange {
  purl_base: string;
  name: string;
  from_versions: string[];
  to_versions: string[];
  from_licenses: string[];
  to_licenses: string[];
}

export interface SBOMDiff {
  from: SBOMSummary;
  to: SBOMSummary;
  added: DiffComponent[];
  removed: DiffComponent[];
  version_changed: ComponentChange[];
  license_changed: ComponentChange[];
  unchanged: number;
}

export interface VersionSeen {
  version: string;
  first_seen: string;
  last_seen: string;
  sboms: number;
  tracks: string[];
}

export interface ComponentHistory {
  purl_base: string;
  name: string;
  first_seen: string | null;
  last_seen: string | null;
  present: boolean;
  versions: VersionSeen[];
  sboms_held: number;
  oldest_held: string | null;
}

export interface ApplicationScanSource {
  id: string;
  name: string;
  type: string;
  scanner_family?: string;
  categories: string[];
  auth_type: string;
  active: boolean;
  tracked_refs?: string[];
  created_at: string;
  disabled_at?: string;
  total_runs: number;
  last_scan_at?: string;
}

export interface ApplicationScanSourcesResponse {
  sources: ApplicationScanSource[];
  total: number;
}

export interface ApplicationPage extends AppSummary {
  context?: ApplicationContext;
  posture_score: number;
  posture_loss: PostureLoss;
  sla: SlaStanding;
  mttr: MeanTimeToFix[];
  coverage: CoverageRow[];
  top_findings: TopFinding[];
  scan_coverage?: CategoryCoverage[];
}
/** The mean days from first seen to fixed, over the last 90 days. */
export interface MeanTimeToFix {
  band: OpenBand;
  days: number;
  fixed: number;
}
/** One kind of testing on the application page (D101). */
export interface CategoryCoverage {
  category: string;
  scanners: string[];
  last_scan?: string;
  open: Partial<Record<OpenBand, number>>;
  /** Something ran that can check this kind, and nothing shows that it did: none found is then not a clean result (D258). */
  unconfirmed?: boolean;
}
export interface OverdueFinding {
  id: string;
  title: string;
  band: string;
  due: string;
  app_slug: string;
  app_name: string;
  vulnerability_id?: string | null;
  rule_id?: string;
}
export interface Overview {
  changes: { since: string; new: number; reopened: number; fixed: number };
  open: Record<OpenBand, number>;
  overdue: OverdueFinding[];
  overdue_total: number;
  sla: SlaStanding;
  posture_score: number;
  posture_loss: PostureLoss;
  top_apps: AppSummary[];
  coverage_gaps: AppSummary[];
}
/** The points taken off the posture score, and for what; with the score they are 1000. */
export interface PostureLoss {
  open_findings: number;
  deadlines: number;
  not_scanned: number;
}
/** One day of a tenant or of an application. */
export interface BandTrendPoint {
  day: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  new: number;
  fixed: number;
}
export interface AgeBuckets {
  under_30: number;
  d30_90: number;
  d90_180: number;
  over_180: number;
}
/** The open findings by when they have to be fixed; each is in exactly one. */
export interface DueBuckets {
  overdue: number;
  in_7_days: number;
  in_30_days: number;
  later: number;
  paused: number;
  none: number;
}
/** What the charts of an application are drawn from (GET /api/v1/applications/{id}/trend). */
export interface RiskHistory {
  days: number;
  points: BandTrendPoint[];
  aging: AgeBuckets;
  due: DueBuckets;
}
/** An application or a team with late findings; the team without a name stands for the applications that name none. */
export interface LateGroup {
  id?: string;
  slug?: string;
  name: string;
  late: number;
  open: number;
}
/** What the charts of the overview are drawn from (GET /api/v1/dashboards/charts). */
export interface TenantCharts extends RiskHistory {
  mttr: MeanTimeToFix[];
  late_applications: LateGroup[];
  late_teams: LateGroup[];
}

/** One tool's view of a finding (internal/query Reporter). */
export interface Reporter {
  scanner: string;
  name: string;
  version?: string;
  first_seen: string;
  last_seen: string;
  reports: number;
  /** The latest scan of this tool still reports it. */
  present: boolean;
  tool_severity: string;
  latest_run_id: string;
  locations: number;
}
/** The same issue as found by another tool: a separate finding in the same correlation group (D24). */
export interface CorrelatedRef { id: string; scanner: string; rule_id: string; state: string }
export interface FindingSources { reported_by: Reporter[]; also_reported_by: CorrelatedRef[] }

/** The package a scanner named for a finding: on the occurrence, not on the finding (GET /findings/{id}). */
export interface PackageEvidence {
  purl?: string;
  component_name?: string;
  installed_version?: string;
  fixed_version?: string;
  manifest_path?: string;
}

/** What the feeds know of a vulnerability, whatever scanner or parser reported it (docs/11). */
export interface VulnerabilityRecord {
  id: string;
  aliases: string[];
  summary?: string;
  description?: string;
  cwes: number[];
  cvss_score?: number;
  cvss_vector?: string;
  scoring_status?: 'scored' | 'awaiting_analysis' | 'under_analysis' | 'unscored';
  nvd_status?: string;
  sync_status?: 'success' | 'failed' | 'pending';
  sync_error?: string;
  updated_at?: string;
  epss_score?: number;
  epss_percentile?: number;
  kev: boolean;
  kev_date_added?: string;
  kev_due_date?: string;
  kev_ransomware: boolean;
  published?: string;
  modified?: string;
  links: string[];
  exploited_by?: string[];
  /** The best public exploit the databases know: none, poc or weaponized. */
  exploit_maturity?: 'none' | 'poc' | 'weaponized';
}
export interface VulnerabilityDetail { id: string; known: boolean; record?: VulnerabilityRecord; links: string[] }

/** Where this tenant has a vulnerability: one row per application, with its assets. */
export interface ImpactApplication {
  id: string;
  slug: string;
  name: string;
  findings: number;
  open: number;
  max_severity: Severity;
  max_risk_score: number;
  asset_ids: string[];
}
/** One installed version of a package that has the vulnerability, and what to upgrade it to. */
export interface ImpactPackage extends PackageVersions {
  name: string;
  purl_base?: string;
  installed_version?: string;
  fixed_version?: string;
  open: number;
}
export interface VulnerabilityImpact { id: string; findings: number; open: number; applications: ImpactApplication[]; packages?: ImpactPackage[]; truncated?: boolean }

/** An in-app message: what a deadline or expiry sweep found (docs/16 D45). */
export interface AppNotification { id: string; kind: string; title: string; body?: string; link?: string; created_at: string; unread: boolean }
export interface NotificationList { items: AppNotification[]; unread: number }

/** One row of the audit log (GET /api/v1/audit, docs/16 D46). */
export interface AuditEntry {
  id: string; at: string; actor: string; action: string; resource_type: string; resource_id?: string;
  detail?: { method?: string; path?: string; status?: number }; ip?: string; request_id?: string;
}
export interface AuditFilter { actor?: string; action?: string }

/** The caller's tenant role and the roles they hold on single applications (docs/16 D48). */
/** The caller's role in the tenant, and the higher ones they hold: on applications (those under a node included) and on hierarchy nodes. */
/** What the caller may do: on the whole tenant, on single applications, and under nodes of the hierarchy. The permissions decide; the roles are names to show. */
export interface MyAccess {
  role: Role;
  permissions: string[];
  applications: Record<string, string>;
  application_permissions: Record<string, string[]>;
  hierarchies: Record<string, string>;
  hierarchy_permissions: Record<string, string[]>;
}
/** A role a binding can name (docs/16 D234): a built-in one, or `custom:<name>` from a CustomRole resource. */
export interface RoleItem {
  role: string;
  display_name?: string;
  description?: string;
  custom: boolean;
  /** the built-in role under a custom one */
  extends?: string;
  /** all it allows, what it takes from the role it extends included */
  permissions: string[];
  resource?: string;
  /** why it gives nothing */
  problem?: string;
  /** why the last change of the resource was refused; what it said before stays in force */
  error?: string;
}
export interface PermissionInfo { name: string; description: string; from: string; tenant_wide: boolean }
/** Somebody of the tenant: a member (active), sent by the identity provider and not here yet (waiting), or switched off by it (off) (docs/16 D235). */
export interface Person {
  id: string;
  name: string;
  email: string;
  /** The role in the tenant; access bindings add to it. None for somebody who is not a member. */
  role?: string;
  state: 'active' | 'waiting' | 'off';
  provider?: string;
  groups: string[];
  last_sign_in?: string;
}
/** A browser where somebody is signed in (docs/16 D268). */
export interface SignIn {
  id: string;
  person: string;
  /** The identity provider; absent for the local administrator. */
  provider?: string;
  signed_in_at: string;
  last_seen_at: string;
  expires_at: string;
  /** The one that asks. */
  current: boolean;
}
/** At most 500 of the total. `everyone`: the list has everybody's, and not only the caller's own. */
export interface SignIns { everyone: boolean; total: number; items: SignIn[] }
/** An API token that is good now. The token itself is not kept by the server. */
export interface AccessToken {
  id: string;
  kind: 'person' | 'pipeline' | 'server';
  name: string;
  /** What it may do now. */
  role: string;
  scan_source?: string;
  created_at: string;
  last_used_at?: string;
  expires_at?: string;
  current: boolean;
}
export interface AccessTokens { everyone: boolean; total: number; items: AccessToken[] }
/** An AI assistant that somebody connected (docs/16 D242). */
export interface Assistant {
  id: string;
  /** What it calls itself. */
  client: string;
  /** Where it was sent back to: unlike its name, that is checked. */
  address: string;
  person: string;
  may_write: boolean;
  created_at: string;
  last_used_at?: string;
  expires_at: string;
}
export interface Assistants {
  /** What an assistant is given to connect; absent when the server lets none. */
  url?: string;
  /** The list has everybody's, and not only the caller's own. */
  everyone: boolean;
  items: Assistant[];
}
export interface RoleCatalogue { items: RoleItem[]; permissions: PermissionInfo[] }
/** A role for one person, token or group on one application, on a part of the hierarchy, or on the whole tenant (D48). */
export interface AccessBinding {
  id: string;
  subject: string;
  subject_kind?: 'user' | 'group' | 'serviceaccount' | (string & {});
  /** the identity provider the subject must have signed in with; absent: any */
  idp?: string;
  /** a built-in role, or custom:<name> */
  role: string;
  /** why it gives nothing: its custom role is not there */
  problem?: string;
  /** one of these three says where */
  application_id?: string;
  hierarchy_path?: string;
  tenant_scope?: boolean;
  application_name?: string;
  managed_by: string;
  /** the AccessBinding or ClusterAccessBinding that gives the role; it is changed there, not here */
  resource?: string;
  created_by: string;
  created_at: string;
}

/** A compliance framework (docs/16 D52). */
export interface Taxonomy {
  id: string; name: string; version: string; source: string; kind: 'cwe' | 'category' | 'rule' | 'provenance' | 'custom'; note?: string; controls: number;
  /** builtin: shipped with Rampart; cluster: installed by the platform; tenant: installed by this tenant (D102). */
  origin?: 'builtin' | 'cluster' | 'tenant';
  scope?: string;
  /** The mark, served by this server (the address it came from stays on the server); absent: the screen draws one. */
  logo?: string;
  window_days?: number;
  /** A resource that does not validate: listed so its owner sees why, never evaluated. */
  error?: string;
}
export interface Attestation {
  id: string; framework_id: string; control_id: string; application_id?: string; status: 'passed' | 'failed';
  note: string; evidence_url?: string; attested_by: string; owner?: string; attested_at: string; expires_at: string;
  /** The renewal ticket opened for it on the tenant's tracker. failed: it gave up after its tries. */
  ticket?: { status: 'reserved' | 'opened' | 'closed' | 'failed'; ref?: string; url?: string; error?: string };
}
/** open: a finding is past its deadline (out of compliance); at_risk: findings are open, none past its deadline yet. */
export type ControlState = 'open' | 'at_risk' | 'clear' | 'not_assessed';
export interface ControlStatus {
  id: string; name: string; description?: string; status: ControlState; overdue?: number; earliest_due?: string;
  /** The status in one sentence: why it reads so, and what would change it. */
  reason?: string;
  open: number; bands: Record<OpenBand, number>;
  /** Risk-accepted findings: approved exceptions, not counted as open. */
  accepted?: number;
  query?: string;
  /** false: the link lists part of what is counted (a control matched two ways). */
  query_exact?: boolean;
  /** Whether `queries` together list all that is counted; `query_exact` is about `query` alone. */
  queries_exact?: boolean;
  /** Per-scanner exact drill-down filters for multi-family rule controls. */
  queries?: { scanner: string; query: string }[];
  evidence?: string[]; needs?: string[];
  assessed_apps?: number; total_apps?: number;
  manual?: boolean; attestation?: Attestation;
}
export interface TaxonomyStatus extends Taxonomy { evaluated_at: string; window_days: number; historical?: boolean; status: ControlStatus[] }

/** A mass-close held by the safety guard for confirmation (docs/16 D22, docs/21 Section 3.2). */
export interface HeldCloseScope {
  tenant_id: string;
  scan_source_id: string;
  scanner_family: string;
  asset_id: string;
  track: string;
}

export interface HeldClose {
  id: string;
  ingest_run_id: string;
  scope: HeldCloseScope;
  finding_ids: string[];
  created_at: string;
  decided_by?: string;
  decision?: string;
  decided_at?: string;
}

/** Saved Explorer View (docs/21 §6.2) */
export interface SavedView {
  id: string;
  tenant_id: string;
  owner: string;
  name: string;
  query: string;
  sort?: string;
  scope: 'tenant' | 'user';
  created_at?: string;
}

/** Finding Group (docs/21 §6.1) */
export interface FindingGroup {
  id: string;
  tenant_id: string;
  name: string;
  description?: string;
  owner?: string;
  /** absent: a tenant-wide group (admin only, D90) */
  application_id?: string;
  member_count?: number;
  progress?: GroupProgress;
  /** The day it is to be finished: a group with one is a campaign (D240). */
  due_on?: string;
  contact?: string;
  /** The filter its findings were chosen with. */
  query?: string;
  closed_at?: string | null;
  closed_by?: string;
  ticket?: GroupTicket;
  created_at?: string;
  updated_at?: string;
}

/** The findings of a group by what became of them; a duplicate is as far as the finding that stands for it. */
export interface GroupProgress { open: number; in_progress: number; fixed: number; dismissed: number; gone?: number }
export interface GroupApplication { id: string; name: string; slug: string; progress: GroupProgress }
/** What a person writes about a group. finding_ids or q choose its first findings, and only when it is made. */
export interface GroupBody {
  name: string;
  description?: string;
  application_id?: string;
  owner?: string;
  due_on?: string;
  contact?: string;
  finding_ids?: string[];
  q?: string;
}

/** A group's one ticket: reserved by the API, opened by the sweeper (D90). */
export interface GroupTicket {
  status: 'reserved' | 'done' | 'failed';
  attempts?: number;
  error?: string;
  requested_by?: string;
  external_ref?: string;
  url?: string;
}

export interface FindingGroupDetail {
  group: FindingGroup;
  finding_ids: string[];
  applications?: GroupApplication[];
}

/** Ingestion Parser Descriptor (docs/19 §2, docs/13 §9) */
export interface ParserDescriptor {
  id: string;
  name: string;
  kind: string;
  version: string;
  support_level: 'cluster' | 'certified' | 'community';
  description: string;
  category?: string;
  capabilities?: string[];
  /** Why the parser is listed and cannot run (its WASM module is not installed on the server). Absent: it can. */
  unavailable?: string;
  /** A report parser, or an SBOM reader. */
  family?: 'report' | 'sbom';
  runtime?: 'wasm' | 'lua' | 'mapping' | '';
  /** Installed for every tenant (a cluster resource) or by this tenant. */
  origin?: 'cluster' | 'tenant';
  /** The CRD resource kind: ClusterParser, ClusterSBOMParser, or Parser */
  resource_kind?: 'ClusterParser' | 'ClusterSBOMParser' | 'Parser';
  /** The Kubernetes CRD resource name: e.g. bandit, semgrep, cyclonedx */
  resource_name?: string;
  /** The WASM module it runs, by name. */
  module?: string;
  /** Installed correctly (ready), its module missing, or its resource refused (with `error`). */
  status?: 'ready' | 'module_missing' | 'refused';
  error?: string;
  /** The last run that used this parser, and the last time one completed. Absent when it has never been used. */
  last_run?: { id: string; status: string; error?: string; at: string };
  last_success?: string;
}

/**
 * What an analyzer did, as the server recorded it. A "test" is a person pressing Test; an "analysis" is Rampart asking the
 * analyzer about an SBOM. Only a test is written today.
 */
export interface AnalyzerEvent {
  id: string;
  event: 'test' | 'analysis';
  outcome: 'succeeded' | 'failed';
  message: string;
  detail?: Record<string, string>;
  duration_ms: number;
  actor?: string;
  created_at: string;
}

/**
 * One analyzer. `external` is a service Rampart calls over gRPC; `sbom` is the matcher inside the server. Which of the
 * remaining fields are set follows from the kind.
 */
export interface AnalyzerItem {
  kind: 'external' | 'sbom';
  /** `cluster`: set by an administrator for every tenant; `tenant`: set by this tenant. */
  scope: 'cluster' | 'tenant';
  namespace?: string;
  name: string;
  enabled: boolean;
  /** The server accepted the resource as written. When it did not, `error` says why. */
  ready: boolean;
  error?: string;
  protocol?: string;
  target?: string;
  timeout_seconds?: number;
  secure?: boolean;
  engine?: string;
  min_confidence?: number;
  include_pre_release?: boolean;
  match_direct_only?: boolean;
  sources?: Record<string, boolean>;
  schedule?: string;
  updated_at: string;
  last_event?: AnalyzerEvent;
}

export interface AnalyzerTestResult {
  ok: boolean;
  outcome: 'succeeded' | 'failed';
  message: string;
  latency_ms: number;
  detail?: Record<string, string>;
  event?: AnalyzerEvent;
}

/** What asking an analyzer to analyse every SBOM answers: how many analyses were queued. Those already pending or running are not queued again. */
export interface AnalyzeResponse {
  queued: number;
}

/** What identifies one analyzer to the test and events calls. */
export interface AnalyzerRef {
  kind: AnalyzerItem['kind'];
  scope: AnalyzerItem['scope'];
  namespace?: string;
  name: string;
}

/** Connector status condition (docs/04, docs/20) */
export interface ConnectorCondition {
  type: string;
  status: 'True' | 'False' | 'Unknown';
  reason?: string;
  message?: string;
  last_transition_time?: string;
}

/** A connector as GET /api/v1/connectors lists it (docs/20, docs/21). */
export interface ConnectorSummary {
  name: string;
  type: string; // the ConnectorType: jira, github, externalTracker, slack, teams, email, webhook, plugin
  /** The catalogue's kind of the type (docs/50): Ticketing lists trackers, Notifiers lists notifiers. Empty for a type the catalogue does not list. */
  kind: 'tracker' | 'notifier' | 'source' | '';
  direction: 'outbound' | 'inbound' | 'bidirectional';
  enabled: boolean;
  /** the resource's spec as the server stores it; for a plugin connector, the package it uses (D94) */
  spec?: {
    plugin?: { name: string };
    /** Which messages the notifier sends (D249); a part that is absent lets everything through. */
    routing?: { minSeverity?: string; applications?: string[] | null; events?: string[] | null };
    externalTracker?: { trackerRef?: { scope?: string; namespace?: string; name?: string }; defaultProject?: string };
  };
  status: {
    conditions?: ConnectorCondition[];
    last_check_time?: string;
    account_id?: string;
  };
  /** Where a two-way tracker sends its changes: the address to set in the tool. Absent for one that only sends. */
  webhook_url?: string;
}

/** An installed IntegrationPackage: a tool described as data (GET /api/v1/integration-packages, D94). */
export interface IntegrationPackageItem {
  name: string;
  kind: string;
  runtime: string;
  version: string;
  description?: string;
  egress: string[];
  secrets: string[];
  config: string[];
  /** The package's configSchema in full; the connector form renders the plugin's config from it (D190). */
  config_schema?: {
    type?: string;
    required?: string[];
    properties?: Record<string, { type?: string; description?: string; enum?: string[] }>;
  };
  error?: string;
  used_by: string[];
  updated_at: string;
}

/** Vulnerability feed item and sync status (docs/16 D86, D88). */
export interface FeedItem {
  name: string;
  display_name: string;
  category: string;
  description: string;
  url: string;
  is_mirror: boolean;
  enabled: boolean;
  /** Why a feed that is not enabled is not run: the ClusterFeed switched it off, egress is denied with no mirror, OSV has no ecosystem, or the server's configuration. */
  disabled_reason?: 'switched_off' | 'egress_denied' | 'no_ecosystem' | 'server_disabled';
  status: 'success' | 'syncing' | 'queued' | 'idle' | 'error' | 'disabled';
  records: number;
  /** The last sync that ended well. */
  last_sync?: string | null;
  /** Why the last sync failed; only while the status is `error`. */
  error?: string | null;
  /** Its place among the feeds that wait in the round that runs: 1 is the next one. */
  queue_position?: number;
  /** When the sync that runs now began. */
  started_at?: string;
  /** How far the sync that runs now is. A feed that is one small file has none. */
  progress?: { part?: string; number?: number; parts?: number; records?: number; total?: number };
  /** When the newest sync ended, well or badly. */
  last_attempt?: string;
  /** How long the last sync that ended well took. */
  duration_ms?: number;
  /** When it is due again. */
  next_sync?: string;
  license?: string;
  attribution?: string;
  /** What the OSV feed reads (D259): a package of any other ecosystem is not compared by the built-in matcher. */
  ecosystems?: { name: string; loaded: boolean; records: number }[];
}

export interface FeedMirrorSpec {
  egress?: 'allow' | 'deny';
  storageMode?: 'lightweight' | 'full' | 'standalone';
  kev?: { url?: string; enabled?: boolean };
  epss?: { url?: string; enabled?: boolean };
  nvd?: { url?: string; tokenFile?: string; enabled?: boolean };
  osv?: { url?: string; ecosystems?: string[]; enabled?: boolean };
  vulnrichment?: { url?: string; tokenFile?: string; enabled?: boolean };
  exploitdb?: { url?: string; tokenFile?: string; enabled?: boolean };
  metasploit?: { url?: string; tokenFile?: string; enabled?: boolean };
  euvd?: { url?: string; tokenFile?: string; enabled?: boolean };
  vulncheckKev?: { url?: string; tokenFile?: string; enabled?: boolean };
  spdxLicenses?: { url?: string; tokenFile?: string; enabled?: boolean };
  sourcePrecedence?: string[];
  custom?: Array<{
    name: string;
    url?: string;
    format: string;
    tokenFile?: string;
    pushTokenFile?: string;
    enabled?: boolean;
  }>;
}

export interface FeedTestResult {
  name: string;
  url: string;
  reachable: boolean;
  status_code: number;
  latency_ms: number;
  message: string;
  error?: string | null;
}

export interface FeedTestConnectionResponse {
  tested_at: string;
  results: FeedTestResult[];
}

export interface FeedSyncResponse {
  status: string;
  feed: string;
  message: string;
  started_at: string;
}

export interface FeedsResponse {
  mirror?: FeedMirrorSpec | null;
  items: FeedItem[];
  /** How often a feed is synced, and how soon one that failed is tried again. */
  interval_seconds?: number;
  retry_seconds?: number;
}

/** Inventory asset summary (docs/13, docs/21) */
export interface InventoryAsset {
  id: string;
  name: string;
  /** repository, image, workload, url, package or host */
  kind: string;
  application_id?: string;
  application_name?: string;
  critical_findings: number;
  high_findings: number;
  medium_findings: number;
  low_findings: number;
  total_findings: number;
  /** Packages of its newest SBOM; 0 when none was sent. */
  component_count: number;
  last_seen_at?: string;
}

/** One vulnerability of the open findings, counted over all of them (GET /vulnerabilities). */
export interface VulnerabilitySummary {
  id: string;
  title: string;
  /** Severity and score are the highest among its open findings. */
  severity: Exclude<Severity, 'unknown'>;
  risk_score: number;
  /** Best CVSS base score (0–10) from NVD/OSV/CISA ADP. Absent when unscored. */
  cvss_score?: number;
  /** From 0 to 1. Absent when no feed has said, which is not zero. */
  epss_score?: number;
  kev: boolean;
  applications: number;
  assets: number;
  open_findings: number;
}

export interface VulnerabilityMatrixPoint {
  vulnerability_id: string;
  title: string;
  severity: Exclude<Severity, 'unknown'>;
  risk_score: number;
  cvss_score?: number;
  cvss_vector?: string;
  epss_score?: number;
  epss_percentile?: number;
  kev: boolean;
  package?: string;
  purl_base?: string;
  installed_version?: string;
  fixed_version?: string;
  latest_version?: string;
  outdated?: string;
  applications: number;
  application_id?: string;
  application_name?: string;
  open_findings: number;
}

export interface VulnerabilityMatrixPackage {
  key: string;
  name: string;
  purl_base?: string;
  latest_version?: string;
  vulnerabilities: number;
  open_findings: number;
  kev: number;
  max_cvss?: number;
  max_epss?: number;
  max_severity: Exclude<Severity, 'unknown'>;
  versions?: string[];
}

/** The points and the packages are cut at the limit; the numbers are of all of them. */
export interface VulnerabilityMatrix {
  points: VulnerabilityMatrixPoint[];
  packages: VulnerabilityMatrixPackage[];
  total_points: number;
  total_packages: number;
  /** Without an EPSS or a CVSS score, or both: not in the plot. */
  unscored: number;
  without_epss: number;
  without_cvss: number;
  truncated?: boolean;
}

/** Where an application stands against one framework (GET /applications/{id}/compliance). */
export interface AppFramework {
  id: string;
  name: string;
  version: string;
  origin?: 'builtin' | 'cluster' | 'tenant';
  logo?: string;
  verdict: 'meets' | 'at_risk' | 'gaps' | 'partial';
  controls: number;
  clear: number;
  open: number;
  at_risk: number;
  not_assessed: number;
  open_findings: number;
  overdue_findings: number;
  earliest_due?: string;
  accepted_findings: number;
  window_days: number;
}
export interface AppCompliance { application: string; evaluated_at: string; frameworks: AppFramework[]; not_in_scope: string[] }

/** A finding in one list of an application's changes (GET /applications/{id}/changes). */
export interface FindingChange {
  id: string;
  vulnerability_id?: string;
  rule_id: string;
  title: string;
  category: string;
  severity: Severity;
  risk_band: Severity;
  risk_score: number;
  state: string;
  resolution?: string;
  asset: string;
  first_seen: string;
  resolved_at?: string | null;
  at: string;
}
export interface ChangeDay { day: string; new: number; closed: number }
export interface ApplicationChanges {
  application: string;
  from: string;
  to: string;
  days: number;
  summary: { new: number; closed: number; reopened: number; open_at_start: number; open_at_end: number; previous: { from: string; to: string; new: number; closed: number } };
  daily: ChangeDay[];
  new: FindingChange[];
  closed: FindingChange[];
  reopened: FindingChange[];
  open: FindingChange[];
  truncated: string[];
}

/** A compliance control an open finding counts against (GET /findings/{id}). */
export interface FindingControl {
  framework_id: string;
  framework: string;
  version: string;
  control_id: string;
  control: string;
  due?: string;
  overdue: boolean;
}

export interface TrackerRefKey {
  scope: string;
  namespace?: string;
  name: string;
}

export interface TrackerEvent {
  id: string;
  event: 'test' | 'check' | string;
  outcome: 'succeeded' | 'failed' | string;
  message: string;
  detail?: Record<string, string>;
  latency_ms: number;
  actor?: string;
  at: string;
}

/** A licence group as GET /api/v1/license-groups gives it (D158). Components name it by key. */
export interface LicenseGroupItem {
  key: string;
  scope: 'cluster' | 'tenant' | string;
  namespace?: string;
  name: string;
  description: string;
  licenses: string[];
  basis: string;
  state: 'ready' | 'refused' | string;
  reason?: string;
  updated_at?: string;
}

/** One licence of the SPDX list (D204). fsf_libre is null when the list does not say. */
export interface SPDXLicenseItem {
  id: string;
  name: string;
  osi_approved: boolean;
  fsf_libre: boolean | null;
  deprecated: boolean;
}

/** GET /api/v1/licenses. No items: the feed is off or has not run, not that nothing is approved. */
export interface SPDXLicenseList {
  items: SPDXLicenseItem[];
  list_version: string;
  released_at: string | null;
}

export interface LicenseGroupList {
  items: LicenseGroupItem[];
  total: number;
  spdx_list_version: string;
}

export interface TrackerContainerItem {
  scope: 'cluster' | 'tenant' | string;
  namespace?: string;
  name: string;
  enabled: boolean;
  state: 'ready' | 'disabled' | 'refused' | string;
  reason?: string;
  protocol: string;
  target?: string;
  tls: 'off' | 'tls' | string;
  timeout_seconds: number;
  bound_connectors: number;
  last_event?: TrackerEvent;
  updated_at?: string;
}

export interface TrackerDeclaredSecret {
  name: string;
  holds?: string;
  purpose?: string;
  required: boolean;
}

export interface TrackerTestResult {
  ok: boolean;
  outcome: string;
  message: string;
  latency_ms: number;
  provider?: string;
  display_name?: string;
  version?: string;
  capabilities?: string[];
  config_schema?: Record<string, unknown>;
  declared_secrets?: TrackerDeclaredSecret[];
  example_yaml?: string;
  detail?: Record<string, string>;
  event?: TrackerEvent;
}

export interface TicketSummary {
  id: string;
  connector: string;
  external_ref: string;
  url?: string;
  state: string;
  finding_count: number;
  created_at: string;
  updated_at: string;
  /** What Rampart is trying to make of the ticket. Absent while it is as it should be. */
  wanted?: string;
  error?: string;
  given_up?: boolean;
  held?: boolean;
  /** How far it is on its platform: todo, doing or done (D287). Absent until it was read there. */
  seen?: string;
  /** The name of its status there. */
  seen_status?: string;
  seen_reason?: string;
  seen_by?: string;
  assignee?: string;
  seen_at?: string;
  /** What Rampart answered to somebody who closed or reopened it there. */
  answer?: string;
  answer_note?: string;
  /** Its tracker can give it to somebody from here (D292). */
  can_assign?: boolean;
}

/** How a tracker of the tenant does (D281). connector is empty for one that cannot be set up. */
export interface TrackerState {
  connector: string;
  active: boolean;
  band?: string;
  started_at?: string;
  health: { state: string; message?: string; since?: string; tries?: number; next_try_at?: string };
  held: number;
  before: number;
  last_read_at?: string;
  /** Its container cannot say how tickets are, so what people do there is not seen. */
  cannot_read?: boolean;
  /** What a person can do with its tickets from here: link one that is there, and give one to somebody (D292). */
  can_find?: boolean;
  can_assign?: boolean;
  last_hook_at?: string;
  /** Why the last webhook was refused. */
  hook_error?: string;
  hook_error_at?: string;
}

/** What of Rampart can have a counterpart on a platform (D282). */
export type MappingKind = 'person' | 'team' | 'application' | 'severity';

export interface TrackerMapping {
  kind: MappingKind;
  source: string;
  /** Empty: somebody chose none. */
  target: string;
  target_name?: string;
  origin: 'resource' | 'screen';
  by?: string;
  at?: string;
}

export interface TrackerScreenKind {
  kind: MappingKind;
  title: string;
  help?: string;
  when_empty?: string;
  /** What the platform is certain about is taken without anybody choosing it. */
  automatic: boolean;
  rows: { source: string; open: number; mapping?: TrackerMapping }[];
  more: boolean;
}

/** The screen that the container of a tracker describes. Rampart draws it. */
export interface TrackerScreen {
  name: string;
  supported: boolean;
  place?: string;
  preview: boolean;
  kinds: TrackerScreenKind[];
  /** Pages that only this container has. */
  pages: ScreenPage[];
}

export interface ScreenPage {
  id: string;
  title: string;
  help?: string;
}

export interface PageContent {
  blocks: PageBlock[];
  actions: PageAction[];
}

export interface PageBlock {
  title?: string;
  text?: string;
  facts?: TicketPreview['fields'];
  table?: { columns: string[]; rows: PageRow[]; empty?: string; more: boolean };
}

export interface PageRow {
  id: string;
  cells: PageCell[];
  /** The actions that this row has. */
  actions?: string[];
}

export interface PageCell {
  text: string;
  link?: string;
  tone?: 'good' | 'warning' | 'bad';
}

export interface PageAction {
  id: string;
  title: string;
  help?: string;
  confirm?: string;
  on_row: boolean;
  fields: ActionField[];
}

export interface ActionField {
  name: string;
  title: string;
  help?: string;
  kind: 'text' | 'long_text' | 'number' | 'yes_no' | 'choice' | 'lookup';
  required: boolean;
  value?: string;
  choices?: TrackerChoice[];
  /** What is searched on the platform. */
  lookup?: string;
}

export interface PageResult {
  message: string;
  link?: string;
}

export interface TrackerChoice {
  id: string;
  name: string;
  hint?: string;
  exact: boolean;
}

export interface TrackerSuggestion {
  source: string;
  choices: TrackerChoice[];
  more: boolean;
  error?: string;
}

export interface TicketPreview {
  title: string;
  body: string;
  fields: { name: string; value: string; because?: string }[];
  notes: string[];
}

export interface TestTicket {
  ref: string;
  url?: string;
  closed: boolean;
  close_error?: string;
}

export interface TicketOutboxItem {
  finding_id: string;
  finding_title?: string;
  severity?: string;
  status: string;
  attempts: number;
  next_attempt_at: string;
  last_error?: string;
  updated_at: string;
}

/** The tickets of one finding, and the one that is still to be opened (D290). */
export interface FindingTickets {
  tickets: TicketSummary[];
  waiting?: TicketOutboxItem;
  /** The tracker the tenant uses. Without one no ticket can be asked for. */
  connection?: string;
  /** It has no ticket because it was open before the tracker was connected. */
  before?: boolean;
  /** The tracker can find a ticket that is there, so one can be linked. */
  can_link?: boolean;
}

/** What became of the findings that a request about tickets names. */
export interface NamedForTickets {
  matched: number;
  has_ticket: number;
  not_open: number;
  failed: { id: string; error: string }[] | null;
}

/** The tickets that were asked for (D291). */
export interface AskedTickets extends NamedForTickets {
  asked: number;
}

/** The ticket that was linked (D292). It is absent when no finding was left to link. */
export interface LinkedTicket extends NamedForTickets {
  linked: number;
  title?: string;
  ticket?: TicketSummary;
  /** Why the comment that says so could not be written on the platform. The ticket is linked all the same. */
  not_told?: string;
}

export interface TicketQueueResponse {
  tickets: TicketSummary[];
  outbox: TicketOutboxItem[];
  configured: boolean;
}

export interface TicketTrackerItem {
  id: string;
  namespace?: string;
  name: string;
  enabled: boolean;
  spec: {
    trackerRef: { scope?: string; namespace?: string; name: string };
    defaultProject?: string;
    ticketing?: { onCritical?: boolean; minBand?: string; maxPerHour?: number };
    twoWaySync?: { enabled?: boolean; webhookUrl?: string };
  };
  status?: {
    webhookURL?: string;
    conditions?: Array<{ type: string; status: string; reason?: string; message?: string }>;
  };
}

export interface PackageRegistryItem {
  origin: 'cluster' | 'tenant';
  namespace?: string;
  name: string;
  spec: {
    enabled?: boolean;
    ecosystem: string;
    url?: string;
    cacheValidity?: string;
    rateLimitPerMinute?: number;
  };
  error?: string;
}

/** A ClusterScanSource (D236): reports that tools keep in the cluster, and this tenant's share of them. */
export interface ClusterSourceItem {
  name: string;
  cluster: string;
  interval: string;
  /** Why nothing is read, such as `Forbidden`; absent while it is read. */
  reason?: string;
  checked_at?: string | null;
  resources: Array<{ resource: string; parser: string; reason?: string; workloads: number; reports: number; read_at?: string | null }>;
  /** Whether the pods are read too, and why they cannot be (D238). */
  running_images?: boolean;
  running_reason?: string;
}

/** A report asked for from object storage (ReportIngest, D177): the run it became, or why it has none (D249). */
export interface ReportIngestItem {
  name: string;
  namespace?: string;
  application?: string;
  parser?: string;
  object_key?: string;
  /** `waiting` is tried again; `refused` stays so until the resource changes; `pending` was not looked at yet. */
  state: 'started' | 'waiting' | 'refused' | 'pending';
  reason?: string;
  message?: string;
  run_id?: string | null;
  /** Absent once retention has removed the run. */
  run_status?: RunRow['status'];
  updated_at: string;
}

/** Where an image comes from. `verified`: a signed provenance says it; else only the upload that named the digest and the commit. */
export interface ImageBuild {
  verified: boolean;
  level?: number;
  repository?: string;
  commit?: string;
  ref?: string;
  run?: string;
  at: string;
}

/** An image that a container of a workload runs, as the cluster says (D238). */
export interface RunningImage {
  workload: { cluster: string; namespace?: string; apiVersion: string; kind: string; name: string };
  container: string;
  reference: string;
  digest?: string;
  pods: number;
  source: string;
  first_seen: string;
  seen_at: string;
  build?: ImageBuild;
}

export interface RunningImages {
  items: RunningImage[];
  /** False when nothing reads the pods: an empty list then says nothing. */
  configured: boolean;
  more?: boolean;
}

/** An exception (D231): the risk of every finding that a condition matches, accepted until a date. */
export interface ExceptionItem {
  namespace: string;
  name: string;
  /** <namespace>/<name> */
  ref: string;
  /** That of its risk acceptance; else `waiting` for the server, `refused` with a problem, or `invalid` when no valid spec was applied. */
  status: string;
  spec: {
    condition: string;
    justification: string;
    impactStatement?: string;
    owner: string;
    expiresAt: string;
    onExpiry?: string;
    restartSlaOnExpiry?: boolean;
    maxFindings?: number;
  };
  acceptance_id?: string | null;
  /** How many it names: it would accept them once approved, or accepted them since. */
  findings: number;
  /** How many it holds accepted now. */
  held: number;
  approver?: string;
  decision_note?: string;
  decided_at?: string | null;
  checked_at?: string | null;
  problem?: string;
  /** Why the last change of the resource was refused. What it said before stays in force. */
  error?: string;
}

/** A dedup policy (D237): it makes one issue of what several tools report about the same flaw. */
/** A ScheduledReport of the tenant (D241). */
export interface ReportSchedule {
  namespace: string;
  name: string;
  title?: string;
  /** Five cron fields, in UTC. */
  schedule: string;
  days: number;
  applications?: string[];
  connectors: string[];
  suspended?: boolean;
  next?: string;
  error?: string;
}
/** A report that was made on its schedule. Without a size it could not be made; the error says why. */
export interface KeptReport {
  id: string;
  /** What the report calls itself on its first page (D284). */
  reference: string;
  source: string;
  title: string;
  due_at: string;
  from: string;
  to: string;
  applications?: string[];
  connectors: string[];
  size: number;
  error?: string;
  created_at: string;
}
export interface Reports { schedules: ReportSchedule[]; items: KeptReport[] }

export interface DedupPolicyItem {
  origin: string;
  namespace?: string;
  name: string;
  ref: string;
  /** Only one policy is used: the tenant's own before the cluster's, the first by name. */
  decides: boolean;
  cross_tool: { enabled: boolean; categories?: string[] };
  error?: string;
}
export interface DedupPolicies { items: DedupPolicyItem[]; configured: boolean; set_aside: number }

/** An automation policy (D228) with what it did so far. */
export interface AutomationPolicyItem {
  origin: string;
  namespace?: string;
  name: string;
  /** cluster:<name>, or <namespace>/<name>. */
  ref: string;
  /** false when it does not run: no valid spec was ever applied. */
  in_force: boolean;
  spec: {
    enabled?: boolean | null;
    description?: string;
    /** `simulate` (the default) records what it would do; `enforce` does it. */
    mode?: string;
    triggers?: string[] | null;
    priority?: number;
    stop?: boolean;
    condition: string;
    actions: {
      setState?: { state: string; justification?: string; impactStatement?: string; note: string } | null;
      setSeverity?: { severity: string; reason: string } | null;
      addTags?: string[] | null;
      setOwner?: string;
      /** One message for all the findings of a scan: in Rampart, and with these connectors (D230). */
      notify?: { connectors?: string[] | null; message?: string } | null;
      failGate?: { reason: string } | null;
    };
  };
  /** How many findings had each outcome the last time the policy looked at them. */
  results: { simulated: number; applied: number; nothing_to_change: number; refused: number; error: number; last_match_at?: string | null };
  error?: string;
}

export interface AutomationMatch {
  finding_id: string;
  title: string;
  severity: string;
  state: string;
  application?: string;
  mode: string;
  outcome: string;
  detail?: string;
  matched_at: string;
}

export interface ComponentPolicyItem {
  origin: 'cluster' | 'tenant';
  namespace?: string;
  name: string;
  spec: {
    enabled?: boolean;
    description?: string;
    /** `audit` (the default) makes findings of severity info; `enforce` uses `severity`. */
    mode?: 'enforce' | 'audit';
    category?: 'license' | 'supply_chain';
    severity?: string;
    title?: string;
    condition: string;
  };
  error?: string;
}

export interface TenantSnapshotItem {
  id: string;
  tenant_id?: string;
  application_id?: string;
  snapshot_date: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  posture_score: number;
  components_total: number;
  components_outdated: number;
  /** Null for a day that was counted before these were kept (D221). */
  components_direct: number | null;
  components_vulnerable: number | null;
  license_groups: Record<string, number> | null;
  created_at: string;
}

export interface TenantCoverageRow {
  application_id: string;
  slug: string;
  name: string;
  team?: string;
  // where the team comes from: the Application resource, or the owner of its Backstage entity (D193)
  team_source?: 'manual' | 'resource' | 'backstage' | '';
  on_call?: string;
  labels?: Record<string, string>;
  covered_categories: string[];
  missing_categories: string[];
  last_scan_at?: string;
}

export interface TenantCoverageResponse {
  window_days: number;
  required: string[];
  items: TenantCoverageRow[];
}

export interface IdentityProviderSummary {
  id: string;
  scope: 'cluster' | 'tenant';
  name: string;
  display_name?: string;
  type: 'oidc' | 'saml';
  enabled: boolean;
  issuer?: string;
  entity_id?: string;
  metadata_url?: string;
  email_domains?: string[];
  /** Those of email_domains a platform admin has not approved: their people are refused. */
  unapproved_domains?: string[];
  saml_metadata_endpoint?: string;
  /** There when the provider manages people and groups by itself: its address, and what it sent to this tenant. */
  scim?: { endpoint: string; users: number; switched_off: number; groups: number; last_change?: string };
}

/** A verified SLSA build provenance (G3, D194). The level is what the server's roots of trust gave it. */
export interface BuildProvenance {
  id: string;
  application_id: string;
  bundle_sha256: string;
  artifact_digest: string;
  artifact_name: string;
  level: 1 | 2 | 3;
  level_reason: string;
  build_type: string;
  builder: string;
  build_config: string;
  source_repository: string;
  source_digest: string;
  source_ref: string;
  runner_environment: string;
  invocation: string;
  issuer_org: string;
  signed_at: string;
  verified_at: string;
  submitted_by: string;
}

export interface ProvenanceList {
  items: BuildProvenance[];
  /** Whether this server has trusted roots and can verify provenance. */
  configured: boolean;
  issuers: string[];
}

/** What a VEX document did, or would do in a dry run (POST /api/v1/vex). */
export interface VEXImportReport {
  format: string;
  dry_run: boolean;
  statements: number;
  /** Findings the statements are about: applied, unchanged, stale and failed together. */
  matched: number;
  applied: number;
  unchanged: number;
  /** Findings that a person decided later than the document. */
  stale: number;
  rejected: VEXRejection[];
  unmatched: VEXRejection[];
  failed: { id: string; error: string; vulnerability: string; package: string; version?: string }[];
  /** The findings decided, 500 at most; `applied` is the number of all. */
  changes: { finding_id: string; vulnerability: string; package: string; version?: string; from: string; to: string; justification?: string }[];
}
export interface VEXRejection {
  vulnerability: string;
  packages?: string[];
  reason: string;
}
