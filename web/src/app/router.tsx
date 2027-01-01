import {
  createRootRoute, createRoute, createRouter, createMemoryHistory, Outlet, redirect,
  useLocation, useNavigate, type RouterHistory,
} from '@tanstack/react-router';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { lazy, Suspense, useEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { switchTenant, toProblem } from '@/api';
import { Button, EmptyState, ProblemMessage } from '@/components';
import { FindingsRoute, type FindingsSearch } from '@/routes/findings/FindingsRoute';
import { LoginPage, type LoginSearch } from '@/routes/login/LoginPage';
import type { ApplicationsSearch } from '@/routes/applications/ApplicationsRoute';
import type { IngestionSearch } from '@/routes/ingestion/IngestionRoute';
import type { ComplianceSearch } from '@/routes/compliance/ComplianceRoute';
import type { WorkflowSearch } from '@/routes/workflow/WorkflowRoute';
import type { AcceptanceStatus } from '@/api/types';
import { NotBuilt } from '@/routes/NotBuilt';
import { PoliciesRoute } from '@/routes/policies/PoliciesRoute';
import { ReportsRoute } from '@/routes/reports/ReportsRoute';
import { ParsersRoute, type ParsersSearch } from '@/routes/parsers/ParsersRoute';
import { Bootstrap } from './Bootstrap';
import { ErrorView } from './ErrorBoundary';
import { NAV_ITEMS } from './nav';
import { useApp, useSession } from './session';
import { Shell } from './Shell';
import { resetForTenantSwitch } from './TopBar';
import { FINDING_TABS, type FindingTab } from '@/routes/findings/tabs';
import { VULNERABILITY_TABS, type VulnerabilityTab } from '@/routes/vulnerabilities/tabs';
import type { TrackerSearch } from '@/routes/ticketing/TrackerRoute';

const ApplicationRoute = lazy(() => import('@/routes/applications/ApplicationRoute').then((m) => ({ default: m.ApplicationRoute })));
const ApplicationsRoute = lazy(() => import('@/routes/applications/ApplicationsRoute').then((m) => ({ default: m.ApplicationsRoute })));
const AdministrationRoute = lazy(() => import('@/routes/administration/AdministrationRoute').then((m) => ({ default: m.AdministrationRoute })));
const ComplianceRoute = lazy(() => import('@/routes/compliance/ComplianceRoute').then((m) => ({ default: m.ComplianceRoute })));
const IngestionRoute = lazy(() => import('@/routes/ingestion/IngestionRoute').then((m) => ({ default: m.IngestionRoute })));
const AboutRoute = lazy(() => import('@/routes/about/AboutRoute').then((m) => ({ default: m.AboutRoute })));
const FeedsRoute = lazy(() => import('@/routes/feeds/FeedsRoute').then((m) => ({ default: m.FeedsRoute })));
const JobsRoute = lazy(() => import('@/routes/jobs/JobsRoute').then((m) => ({ default: m.JobsRoute })));
const TrackerRoute = lazy(() => import('@/routes/ticketing/TrackerRoute').then((m) => ({ default: m.TrackerRoute })));
const TicketingRoute = lazy(() => import('@/routes/ticketing/TicketingRoute').then((m) => ({ default: m.TicketingRoute })));
const NotifiersRoute = lazy(() => import('@/routes/notifiers/NotifiersRoute').then((m) => ({ default: m.NotifiersRoute })));
const InventoryRoute = lazy(() => import('@/routes/inventory/InventoryRoute').then((m) => ({ default: m.InventoryRoute })));
const OverviewRoute = lazy(() => import('@/routes/overview/OverviewRoute').then((m) => ({ default: m.OverviewRoute })));
const VulnerabilitiesRoute = lazy(() => import('@/routes/vulnerabilities/VulnerabilitiesRoute').then((m) => ({ default: m.VulnerabilitiesRoute })));
const VulnerabilityDetailRoute = lazy(() => import('@/routes/vulnerabilities/VulnerabilityDetailRoute').then((m) => ({ default: m.VulnerabilityDetailRoute })));
const FindingDetailRoute = lazy(() => import('@/routes/findings/FindingDetailRoute').then((m) => ({ default: m.FindingDetailRoute })));
const WorkflowRoute = lazy(() => import('@/routes/workflow/WorkflowRoute').then((m) => ({ default: m.WorkflowRoute })));
const IdentityProvidersRoute = lazy(() => import('@/routes/identity-providers/IdentityProvidersRoute').then((m) => ({ default: m.IdentityProvidersRoute })));

const str = (v: unknown) => (typeof v === 'string' && v ? v : undefined);

const rootRoute = createRootRoute({
  component: () => (
    <Bootstrap>
      <Outlet />
    </Bootstrap>
  ),
  errorComponent: ({ error }) => <ErrorView error={error} />,
  notFoundComponent: NotFound,
});

function NotFound() {
  const { t } = useTranslation();
  return (
    <div className="p-6">
      <EmptyState title={t('notFound.title')}>{t('notFound.body')}</EmptyState>
    </div>
  );
}

/** Behind sign-in: without a session, go to the login screen and remember where we were. */
function Guard() {
  const { session } = useApp();
  const loc = useLocation();
  const navigate = useNavigate();
  const href = loc.href;
  const sent = useRef(false);
  useEffect(() => {
    if (session || sent.current) return;
    sent.current = true;
    const m = /^\/t\/([^/]+)(?:\/|$)/.exec(loc.pathname);
    if (m?.[1]) {
      let tenant = m[1];
      try { tenant = decodeURIComponent(m[1]); } catch { /* keep raw segment */ }
      void navigate({ to: '/t/$tenant/login', params: { tenant }, search: { return_to: href }, replace: true });
    } else {
      void navigate({ to: '/login', search: { return_to: href }, replace: true });
    }
  }, [session, href, loc.pathname, navigate]);
  if (!session) return null;
  return <Shell />;
}

const validateLogin = (s: Record<string, unknown>): LoginSearch => ({
  return_to: str(s.return_to),
  error: str(s.error),
  request_id: str(s.request_id),
});

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/login',
  validateSearch: validateLogin,
  component: function Login() {
    return <LoginPage search={loginRoute.useSearch()} />;
  },
});
const tenantLoginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/t/$tenant/login',
  validateSearch: validateLogin,
  component: function TenantLogin() {
    return <LoginPage tenant={tenantLoginRoute.useParams().tenant} search={tenantLoginRoute.useSearch()} />;
  },
});

const appRoute = createRoute({ getParentRoute: () => rootRoute, id: 'app', component: Guard });

const validateFindings = (s: Record<string, unknown>): FindingsSearch => ({
  q: str(s.q),
  sel: str(s.sel),
  sort: str(s.sort),
  density: s.density === 'compact' ? 'compact' : undefined,
});

const indexRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/',
  beforeLoad: () => {
    throw redirect({ to: '/findings' });
  },
});
const findingsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/findings',
  validateSearch: validateFindings,
  component: function Findings() {
    return <FindingsRoute search={findingsRoute.useSearch()} />;
  },
});
const findingDetailRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/findings/$id',
  validateSearch: (s: Record<string, unknown>): { tab?: FindingTab } => ({ tab: FINDING_TABS.find((x) => x === s.tab) }),
  component: function FindingDetail() {
    return <FindingDetailRoute id={findingDetailRoute.useParams().id} tab={findingDetailRoute.useSearch().tab} />;
  },
});
function DeepFindingGate({ tenant, id, search }: { tenant: string; id: string; search: FindingsSearch }) {
  const { session } = useSession();
  const qc = useQueryClient();
  const m = useMutation({
    mutationFn: () => switchTenant(tenant),
    onSuccess: async () => {
      await resetForTenantSwitch(qc);
    },
  });
  if (session.tenant.slug === tenant) {
    return <FindingsRoute search={search} deepLinkId={id} />;
  }
  return (
    <div className="p-6">
      <EmptyState
        title={`Finding link is for tenant "${tenant}"`}
        action={(
          <Button variant="primary" loading={m.isPending} onClick={() => m.mutate()}>
            Switch to {tenant}
          </Button>
        )}
      >
        You are currently viewing {session.tenant.name} ({session.tenant.slug}). Switch tenants to open this finding.
      </EmptyState>
      {m.isError && (
        <div className="mx-auto mt-4 max-w-[526px]">
          <ProblemMessage problem={toProblem(m.error)} title={`Could not switch to "${tenant}"`} />
        </div>
      )}
    </div>
  );
}

/** Deep link used in tickets and chat: /t/<tenant>/findings/<id>. */
const deepFindingRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/t/$tenant/findings/$id',
  validateSearch: validateFindings,
  component: function DeepFinding() {
    const { tenant, id } = deepFindingRoute.useParams();
    return <DeepFindingGate tenant={tenant} id={id} search={deepFindingRoute.useSearch()} />;
  },
});

const ingestionRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/ingestion',
  validateSearch: (s: Record<string, unknown>): IngestionSearch => ({ sel: str(s.sel), tab: s.tab === 'storage' || s.tab === 'cluster' || s.tab === 'gate' ? s.tab : undefined }),
  component: function Ingestion() {
    return <IngestionRoute search={ingestionRoute.useSearch()} />;
  },
});

const parsersRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/parsers',
  validateSearch: (s: Record<string, unknown>): ParsersSearch => ({ tab: s.tab === 'sbom' || s.tab === 'analyzers' ? s.tab : undefined }),
  component: function Parsers() {
    return <ParsersRoute search={parsersRoute.useSearch()} />;
  },
});

const workflowRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/workflow',
  validateSearch: (s: Record<string, unknown>): WorkflowSearch => ({
    tab: s.tab === 'held_closes' || s.tab === 'groups' ? s.tab : undefined,
    sel: str(s.sel),
    status: ['pending', 'approved', 'rejected', 'expired', 'revoked'].includes(s.status as string) ? (s.status as AcceptanceStatus) : undefined,
    run_id: str(s.run_id),
  }),
  component: function Workflow() {
    return <WorkflowRoute search={workflowRoute.useSearch()} />;
  },
});

export interface ApplicationSearch {
  tab?: 'overview' | 'cves' | 'sbom' | 'graph' | 'licenses' | 'attest' | 'sources' | 'builds' | 'ownership' | 'settings';
}

const overviewRoute = createRoute({ getParentRoute: () => appRoute, path: '/overview', component: OverviewRoute });
const applicationsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/applications',
  validateSearch: (s: Record<string, unknown>): ApplicationsSearch => ({
    group: s.group === 'repository' || s.group === 'unit' ? s.group : undefined,
    view: s.view === 'table' || s.view === 'tree' ? s.view : undefined,
  }),
  component: function Applications() {
    return <ApplicationsRoute search={applicationsRoute.useSearch()} />;
  },
});
const applicationRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/applications/$id',
  validateSearch: (s: Record<string, unknown>): ApplicationSearch => ({
    tab: ['overview', 'cves', 'sbom', 'graph', 'licenses', 'attest', 'sources', 'builds', 'ownership', 'settings'].includes(s.tab as string) ? (s.tab as ApplicationSearch['tab']) : undefined,
  }),
  component: function Application() {
    return <ApplicationRoute id={applicationRoute.useParams().id} search={applicationRoute.useSearch()} />;
  },
});

const administrationRoute = createRoute({ getParentRoute: () => appRoute, path: '/administration', component: AdministrationRoute });

const complianceRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/compliance',
  validateSearch: (s: Record<string, unknown>): ComplianceSearch => ({ framework: str(s.framework), application: str(s.application) }),
  component: function Compliance() {
    return <ComplianceRoute search={complianceRoute.useSearch()} />;
  },
});

const reportsRoute = createRoute({ getParentRoute: () => appRoute, path: '/reports', component: ReportsRoute });
const policiesRoute = createRoute({ getParentRoute: () => appRoute, path: '/policies', component: PoliciesRoute });
const aboutRoute = createRoute({ getParentRoute: () => appRoute, path: '/about', component: AboutRoute });
const jobsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/jobs',
  validateSearch: (s: Record<string, unknown>): { tab?: 'schedule' } => ({ tab: s.tab === 'schedule' ? 'schedule' : undefined }),
  component: function Jobs() {
    return <JobsRoute tab={jobsRoute.useSearch().tab} />;
  },
});
const feedsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/feeds',
  validateSearch: (s: Record<string, unknown>): { tab?: 'registries' } => ({ tab: s.tab === 'registries' ? 'registries' : undefined }),
  component: function Feeds() {
    return <FeedsRoute tab={feedsRoute.useSearch().tab} />;
  },
});
const ticketingRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/ticketing',
  validateSearch: (s: Record<string, unknown>): { tab?: 'containers' | 'bindings' | 'queue' } => ({
    tab: ['containers', 'bindings', 'queue'].includes(s.tab as string) ? (s.tab as 'containers' | 'bindings' | 'queue') : undefined,
  }),
  component: function Ticketing() {
    return <TicketingRoute search={ticketingRoute.useSearch()} />;
  },
});
const trackerRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/ticketing/$name',
  validateSearch: (s: Record<string, unknown>): TrackerSearch => ({
    tab: s.tab === 'try' ? 'try' : undefined,
    kind: ['person', 'team', 'application', 'severity'].includes(s.kind as string) ? (s.kind as TrackerSearch['kind']) : undefined,
    page: typeof s.page === 'string' ? s.page : undefined,
  }),
  component: function Tracker() {
    const { name } = trackerRoute.useParams();
    return <TrackerRoute key={name} name={name} search={trackerRoute.useSearch()} />;
  },
});
const notifiersRoute = createRoute({ getParentRoute: () => appRoute, path: '/notifiers', component: NotifiersRoute });
const identityProvidersRoute = createRoute({ getParentRoute: () => appRoute, path: '/identity-providers', component: IdentityProvidersRoute });
// /integrations was retired (docs/50): its notifiers moved to /notifiers, its parser packages to /parsers and its
// tokens text to /administration. Old links and bookmarks land on /notifiers; kept for two releases.
const integrationsRedirect = createRoute({
  getParentRoute: () => appRoute,
  path: '/integrations',
  beforeLoad: () => {
    throw redirect({ to: '/notifiers', replace: true });
  },
});

const inventoryRoute = createRoute({ getParentRoute: () => appRoute, path: '/inventory', component: InventoryRoute });

const vulnerabilitiesRoute = createRoute({ getParentRoute: () => appRoute, path: '/vulnerabilities', component: VulnerabilitiesRoute });
const vulnerabilityRoute = createRoute({
  getParentRoute: () => appRoute,
  path: '/vulnerabilities/$id',
  validateSearch: (s: Record<string, unknown>): { tab?: VulnerabilityTab } => ({ tab: VULNERABILITY_TABS.find((x) => x === s.tab) }),
  component: function VulnerabilityDetail() {
    return <VulnerabilityDetailRoute id={vulnerabilityRoute.useParams().id} tab={vulnerabilityRoute.useSearch().tab} />;
  },
});

const BUILT = new Set(['reports', 'parsers', 'policies', 'findings', 'ingestion', 'workflow', 'overview', 'applications', 'administration', 'compliance', 'feeds', 'jobs', 'ticketing', 'notifiers', 'inventory', 'vulnerabilities']);
const placeholderRoutes = NAV_ITEMS.filter((n) => !BUILT.has(n.id)).map((item) =>
  createRoute({ getParentRoute: () => appRoute, path: item.path, component: () => <NotBuilt item={item} /> }),
);

// Dev only: the style guide is a lazy chunk and is not registered in production builds.
const Styleguide = lazy(() => import('@/routes/styleguide/Styleguide').then((m) => ({ default: m.Styleguide })));
const styleguideRoute = createRoute({ getParentRoute: () => rootRoute, path: '/styleguide', component: () => <Suspense fallback={null}><Styleguide /></Suspense> });

const routeTree = rootRoute.addChildren([
  loginRoute,
  ...(import.meta.env.DEV ? [styleguideRoute] : []),
  tenantLoginRoute,
  appRoute.addChildren([
    indexRoute,
    findingsRoute,
    findingDetailRoute,
    deepFindingRoute,
    ingestionRoute,
    parsersRoute,
    workflowRoute,
    overviewRoute,
    applicationsRoute,
    applicationRoute,
    administrationRoute,
    complianceRoute,
    aboutRoute,
    policiesRoute,
    reportsRoute,
    feedsRoute,
    jobsRoute,
    ticketingRoute,
    trackerRoute,
    notifiersRoute,
    identityProvidersRoute,
    integrationsRedirect,
    inventoryRoute,
    vulnerabilitiesRoute,
    vulnerabilityRoute,
    ...placeholderRoutes,
  ]),
]);

export function makeRouter(history?: RouterHistory) {
  return createRouter({ routeTree, history, defaultPreload: false });
}
export { createMemoryHistory };

declare module '@tanstack/react-router' {
  interface Register {
    router: ReturnType<typeof makeRouter>;
  }
}
