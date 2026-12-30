/** The one query-key factory. SSE invalidation (Phase 3) relies on these prefixes. */
export const qk = {
  uiConfig: () => ['ui-config'] as const,
  tenantUiConfig: (tenant: string) => ['ui-config', tenant] as const,
  session: () => ['session'] as const,
  permissions: () => ['me', 'permissions'] as const,
  tenants: () => ['me', 'tenants'] as const,
  acceptances: {
    all: () => ['acceptances'] as const,
    list: (status: string) => ['acceptances', 'list', status] as const,
    one: (id: string) => ['acceptances', 'one', id] as const,
    proofs: (id: string) => ['acceptances', 'proofs', id] as const,
  },
  settings: () => ['settings'] as const,
  limits: () => ['limits'] as const,
  retention: () => ['retention'] as const,
  roles: () => ['roles'] as const,
  assistants: ['assistants'] as const,
  sessions: ['sessions'] as const,
  tokens: ['tokens'] as const,
  people: (search: string) => ['people', search] as const,
  audit: (f: { actor?: string; action?: string }) => ['audit', f.actor ?? '', f.action ?? ''] as const,
  access: () => ['access'] as const,
  bindings: () => ['bindings'] as const,
  hierarchy: () => ['hierarchy'] as const,
  taxonomies: () => ['taxonomies'] as const,
  taxonomyStatus: (id: string, app: string, at = '') => ['taxonomies', 'status', id, app, at] as const,
  taxonomyHistory: (id: string) => ['taxonomies', 'history', id] as const,
  notifications: () => ['notifications'] as const,
  applications: {
    all: () => ['applications'] as const,
    list: () => ['applications', 'list'] as const,
    one: (id: string) => ['applications', 'one', id] as const,
    trend: (id: string, days: number) => ['applications', 'trend', id, days] as const,
    compliance: (id: string) => ['applications', 'compliance', id] as const,
    changes: (id: string, from: string, to: string) => ['applications', 'changes', id, from, to] as const,
    freshness: (id: string) => ['applications', id, 'freshness'] as const,
    sources: (id: string) => ['applications', id, 'sources'] as const,
    codeowners: (id: string) => ['applications', id, 'codeowners'] as const,
    ownership: (id: string) => ['applications', id, 'ownership'] as const,
    catalogInfo: (id: string) => ['applications', id, 'catalog-info'] as const,
    releases: (id: string) => ['applications', id, 'releases'] as const,
    provenance: (id: string) => ['applications', id, 'provenance'] as const,
    running: (id: string) => ['applications', id, 'running'] as const,
    sboms: (id: string, track: string) => ['applications', id, 'sboms', track] as const,
    sbomDiff: (id: string, from: string, to: string) => ['applications', id, 'sboms', 'diff', from, to] as const,
    components: (id: string) => ['applications', id, 'components'] as const,
    packageFindings: (id: string, purlBase: string) => ['findings', 'package', id, purlBase] as const,
    componentHistory: (id: string, purlBase: string) => ['applications', id, 'components', 'history', purlBase] as const,
  },
  teams: () => ['teams'] as const,
  scoring: () => ['scoring'] as const,
  overview: () => ['overview'] as const,
  jobs: () => ['jobs'] as const,
  charts: (days?: number) => (days === undefined ? (['charts'] as const) : (['charts', days] as const)),
  heldCloses: {
    all: () => ['held-closes'] as const,
    list: (decision?: string) => ['held-closes', 'list', decision ?? ''] as const,
  },
  gateVerdicts: {
    all: () => ['gate-verdicts'] as const,
    list: (application: string, outcome: string) => ['gate-verdicts', 'list', application, outcome] as const,
  },
  runs: {
    all: () => ['runs'] as const,
    list: () => ['runs', 'list'] as const,
    one: (id: string) => ['runs', 'one', id] as const,
    fromStorage: () => ['runs', 'from-storage'] as const,
  },
  findings: {
    all: () => ['findings'] as const,
    one: (id: string) => ['findings', 'one', id] as const,
    events: (id: string) => ['findings', 'events', id] as const,
    sources: (id: string) => ['findings', 'sources', id] as const,
    occurrences: (id: string) => ['findings', 'occurrences', id] as const,
    running: (id: string) => ['findings', 'running', id] as const,
    controls: (id: string) => ['findings', 'controls', id] as const,
    list: (q: string, sort: string) => ['findings', 'list', { q, sort }] as const,
    count: (q: string) => ['findings', 'count', q] as const,
  },
  vulns: {
    one: (id: string) => ['vulns', 'one', id] as const,
    impact: (id: string) => ['vulns', 'impact', id] as const,
    pkg: (findingId: string) => ['findings', 'package', findingId] as const,
  },
  views: {
    all: () => ['views'] as const,
    list: () => ['views', 'list'] as const,
  },
  groups: {
    all: () => ['groups'] as const,
    list: () => ['groups', 'list'] as const,
    one: (id: string) => ['groups', 'one', id] as const,
    ofFinding: (id: string) => ['groups', 'finding', id] as const,
  },
  connectors: {
    all: () => ['connectors'] as const,
    list: () => ['connectors', 'list'] as const,
    packages: () => ['connectors', 'packages'] as const,
  },
  feeds: {
    all: () => ['feeds'] as const,
    list: () => ['feeds', 'list'] as const,
  },
  inventory: {
    all: () => ['inventory'] as const,
    list: () => ['inventory', 'list'] as const,
    components: (q: string) => ['inventory', 'components', q] as const,
  },
  vulnerabilities: {
    all: () => ['vulnerabilities'] as const,
    list: (q: string, kev: boolean) => ['vulnerabilities', 'list', q, kev] as const,
    matrix: (args: { applicationId?: string; q?: string; kev?: boolean; packages?: string[]; limit?: number }) =>
      ['vulnerabilities', 'matrix', args.applicationId ?? '', args.q ?? '', Boolean(args.kev), args.limit ?? 500, args.packages ?? []] as const,
  },
  parsers: {
    all: () => ['parsers'] as const,
    list: () => ['parsers', 'list'] as const,
  },
  analyzers: {
    all: () => ['analyzers'] as const,
    list: () => ['analyzers', 'list'] as const,
    events: (ref: { kind: string; scope: string; namespace?: string; name: string }) =>
      ['analyzers', 'events', ref.kind, ref.scope, ref.namespace ?? '', ref.name] as const,
  },
  trackers: {
    all: () => ['trackers'] as const,
    list: () => ['trackers', 'list'] as const,
    events: (ref: { scope: string; namespace?: string; name: string }) =>
      ['trackers', 'events', ref.scope, ref.namespace ?? '', ref.name] as const,
  },
  licenses: {
    list: () => ['licenses', 'list'] as const,
  },
  licenseGroups: {
    list: () => ['license-groups', 'list'] as const,
  },
  tickets: {
    all: () => ['tickets'] as const,
    list: () => ['tickets', 'list'] as const,
    trackers: () => ['tickets', 'trackers'] as const,
  },
  clusterSources: {
    list: () => ['cluster-sources', 'list'] as const,
  },
  registries: {
    list: () => ['registries', 'list'] as const,
  },
  exceptions: {
    all: () => ['exceptions'] as const,
    list: () => ['exceptions', 'list'] as const,
  },
  reports: {
    list: () => ['reports', 'list'] as const,
  },
  dedupPolicies: {
    list: () => ['dedup-policies', 'list'] as const,
  },
  automationPolicies: {
    list: () => ['automation-policies', 'list'] as const,
    matches: (ref: string) => ['automation-policies', 'matches', ref] as const,
  },
  componentPolicies: {
    list: () => ['component-policies', 'list'] as const,
  },
  snapshots: {
    list: (appId?: string, days = 14) => ['snapshots', 'list', appId ?? 'tenant', days] as const,
  },
  coverage: {
    list: (days = 30) => ['coverage', 'list', days] as const,
  },
  identityProviders: {
    list: () => ['identity-providers', 'list'] as const,
  },
};
