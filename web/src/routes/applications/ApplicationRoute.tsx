import { IconGate, IconGraph, IconIngestion, IconOverview, IconPackage, IconPeople, IconPolicies, IconScales, IconShieldCheck, IconVulnerabilities } from '@/components/icons';
import { GateVerdicts } from '@/features/gate/GateVerdicts';
import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { getApplication, getApplicationTrend, getScoring, getVulnerabilityMatrix, qk, toProblem } from '@/api';
import type { ApplicationPage } from '@/api/types';
import { ApplicationScoreCard, BandShape, BAND_LABEL, BAND_TEXT_CLASS, DeadlineBar, EmptyState, ProblemMessage, Skeleton, Table, TBody, Td, Th, THead, Tr, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components';
import { CvssEpssMatrixSection, PackageMatrixTable, usePackageMatrix, type MatrixLayout } from '@/features/cve-matrix';
import { PostureGauge, PostureOverTime, RiskCharts, TimeToFix } from '@/features/risk/RiskCharts';
import { openText, whereText, worstBand } from '@/lib/apps';
import { PackageCheck } from './PackageCheck';
import { ChangesSection, FindingDetailModal, type FindingDetailTarget } from './ChangesSection';
import { ComponentsOverTime } from './ComponentsOverTime';
import { ComplianceSummary } from './ComplianceSummary';
import { ScanCoverage } from './ScanCoverage';
import { ApplicationSBOMSection } from './ApplicationSBOMSection';
import { ApplicationAttestSection } from './ApplicationAttestSection';
import { ApplicationReleasesSection } from './ApplicationReleasesSection';
import { ApplicationOwnershipSection } from './ApplicationOwnershipSection';
import { ApplicationProvenanceSection } from './ApplicationProvenanceSection';
import { ApplicationRunningSection } from './ApplicationRunningSection';
import { cn } from '@/lib/cn';
import { ApplicationSettingsSection } from './ApplicationSettingsSection';
import { ApplicationDependencyGraphSection } from './ApplicationDependencyGraphSection';
import { ApplicationLicensesSection } from './ApplicationLicensesSection';
import { ApplicationSourcesSection } from './ApplicationSourcesSection';
import { thresholdsFrom, toBand } from '@/lib/band';
import { absoluteDate, dueShort, shortAge } from '@/lib/format';

export type AppTab = 'overview' | 'cves' | 'sbom' | 'graph' | 'licenses' | 'attest' | 'sources' | 'builds' | 'ownership' | 'settings';

/** One application: where it stands, its deadlines, how fast things get fixed, its worst findings and its coverage. */
export function ApplicationRoute({ id, search }: { id: string; search?: { tab?: string } }) {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.applications.one(id), queryFn: ({ signal }) => getApplication(id, signal), retry: false });
  useEffect(() => {
    document.title = `${q.data?.name ?? t('apps.title')} - Rampart`;
  }, [q.data?.name, t]);

  if (q.isPending) {
    return (
      <div className="p-6" aria-busy="true" aria-label={t('common.loading')}>
        <Skeleton className="mb-4 h-6 w-64" />
        <Skeleton className="h-3 w-96" />
      </div>
    );
  }
  if (q.isError) {
    const p = toProblem(q.error);
    return (
      <div className="p-6">
        <Link to="/applications" className="text-15">{t('apps.back')}</Link>
        <div className="mt-4"><ProblemMessage problem={p} title={t('apps.pageFailed')} onRetry={p.status === 404 ? undefined : () => void q.refetch()} /></div>
      </div>
    );
  }
  return <Page key={q.data.id} app={q.data} search={search} />;
}

function Page({ app, search }: { app: ApplicationPage; search?: { tab?: string } }) {
  const navigate = useNavigate();
  const tab: AppTab = search?.tab && ['overview', 'cves', 'sbom', 'graph', 'licenses', 'attest', 'sources', 'builds', 'ownership', 'settings'].includes(search.tab)
    ? (search.tab as AppTab)
    : 'overview';

  const handleTabChange = (val: string) => {
    const nextTab = val as AppTab;
    void navigate({
      to: '/applications/$id',
      params: { id: app.id },
      search: (prev: Record<string, unknown>) => ({
        ...prev,
        tab: nextTab === 'overview' ? undefined : nextTab,
      }),
      replace: true,
    });
  };

  const { t } = useTranslation();
  const text = openText(app.open, t);
  const [now] = useState(() => Date.now()); // the clock the page was opened at
  const [selectedFinding, setSelectedFinding] = useState<FindingDetailTarget | null>(null);
  const appQuerySlug = app.slug || `"${app.name}"`;

  const totalOpenFindings = app.open ? app.open.critical + app.open.high + app.open.medium + app.open.low : 0;
  // The band is the server's (the worst band among the open findings) and the bounds are the policy's (docs/51 step 3.1).
  const appBand = worstBand(app.open);
  const scoring = useQuery({ queryKey: qk.scoring(), queryFn: ({ signal }) => getScoring(signal), staleTime: 60_000 });
  const thresholds = thresholdsFrom(scoring.data?.risk.bands);

  return (
    <div className="h-full overflow-y-auto">
      <article className={cn('mx-auto px-6 py-5', tab === 'graph' || tab === 'cves' ? 'max-w-[1600px]' : 'max-w-[1234px]')}>
        <Link to="/applications" className="text-15">{t('apps.back')}</Link>
        <div className="mt-2 flex flex-wrap items-baseline justify-between gap-3">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="display text-32 leading-tight">{app.name}</h1>
              {app.version && (
                <span data-testid="app-version-badge" className="font-mono text-15 text-ink-2">
                  {app.version}
                </span>
              )}
              {app.tags && app.tags.length > 0 && (
                <span className="ms-1 text-15 text-ink-2">{app.tags.join(', ')}</span>
              )}
            </div>
            <p className="mt-1 text-15 text-ink-2">
              {t('apps.criticality', { level: app.business_criticality })}
              {app.internet_facing ? `, ${t('apps.internetFacing')}` : ''}
              {whereText(app, t) ? `. ${whereText(app, t)}` : ''}
              {app.last_scan ? `. ${t('apps.colScan')}: ${absoluteDate(app.last_scan)}` : `. ${t('apps.never')}`}
            </p>
          </div>
          <p data-testid="app-posture-badge" className="m-0 flex flex-wrap items-center gap-x-2 gap-y-1 text-15">
            {appBand ? <BandShape band={appBand} size={15} /> : null}
            <span className={cn('font-semibold tnum', appBand ? BAND_TEXT_CLASS[appBand] : 'text-ink-2')}>{app.risk_score ?? 0}</span>
            <span className="text-ink">{appBand ? BAND_LABEL[appBand] : t('apps.scoreNoBand')}</span>
            {app.open && totalOpenFindings > 0 && (
              // The count takes the colour of the worst band among them, never red by default.
              <span data-testid="app-open-count" className={cn('tnum', appBand ? BAND_TEXT_CLASS[appBand] : 'text-ink-2')}>{t('apps.headerOpen', { count: totalOpenFindings })}</span>
            )}
            {(app.sla?.breached ?? 0) > 0 && (
              <span className="font-semibold text-ink">{t('apps.scoreBreached', { count: app.sla.breached })}</span>
            )}
          </p>
        </div>

        {/* Top-Level Tabs Navigation */}
        <section className="mt-6">
          <Tabs value={tab} onValueChange={handleTabChange}>
            <TabsList label={t('apps.sectionsNav', { defaultValue: 'Application Sections' })}>
              <TabsTrigger value="overview" icon={IconOverview}>
                {t('apps.tabOverview', { defaultValue: 'Overview' })}
              </TabsTrigger>
              <TabsTrigger value="cves" icon={IconVulnerabilities}>
                {t('apps.tabCVEs', { defaultValue: 'CVEs and activity' })}
              </TabsTrigger>
              <TabsTrigger value="sbom" icon={IconPackage}>
                {t('apps.tabSBOM', { defaultValue: 'SBOM' })}
              </TabsTrigger>
              <TabsTrigger value="graph" icon={IconGraph}>
                {t('apps.tabGraph', { defaultValue: 'Dependencies' })}
              </TabsTrigger>
              <TabsTrigger value="licenses" icon={IconScales}>
                {t('apps.tabLicenses', { defaultValue: 'Licenses' })}
              </TabsTrigger>
              <TabsTrigger value="attest" icon={IconShieldCheck}>
                {t('apps.tabAttest', { defaultValue: 'Attestations' })}
              </TabsTrigger>
              <TabsTrigger value="sources" icon={IconIngestion}>
                {t('apps.tabSources', { defaultValue: 'Sources' })}
              </TabsTrigger>
              <TabsTrigger value="builds" icon={IconGate}>{t('gate.tabBuilds')}</TabsTrigger>
              <TabsTrigger value="ownership" icon={IconPeople}>{t('ownership.tab')}</TabsTrigger>
              <TabsTrigger value="settings" icon={IconPolicies}>{t('appSettings.tab')}</TabsTrigger>
            </TabsList>

            <TabsContent value="overview" forceMount className="mt-4 data-[state=inactive]:hidden focus-visible:outline-none">
              <ApplicationScoreCard app={app} appQuerySlug={appQuerySlug} thresholds={thresholds} className="mb-6" />

              <div className="grid grid-cols-[minmax(0,1fr)] gap-x-10 gap-y-6 tablet:grid-cols-[repeat(2,minmax(0,1fr))]">
              <section aria-labelledby="app-summary">
                <h2 id="app-summary" className="mb-1 text-16 font-semibold">{t('apps.summary')}</h2>
                <p className="m-0 text-15">
                  <span className="font-medium">{t('apps.openFindings')}: </span>
                  {text || t('apps.noOpen')}.
                </p>
                <p className="m-0 mt-1 text-15 text-ink-2">{t('apps.riskLine', { score: app.risk_score, exposure: app.exposure_count })}</p>
                <Link to="/findings" search={{ q: `app:${appQuerySlug} state:open,under_investigation,affected` }} className="mt-1 inline-block text-15">{t('apps.seeAll')}</Link>
              </section>
              <PostureGauge appId={app.id} score={app.posture_score} loss={app.posture_loss} />
              </div>

              <RiskOverTime app={app} slug={appQuerySlug} />

              <ApplicationReleasesSection app={app} />

              <ApplicationRunningSection app={app} />

              <ComplianceSummary appId={app.id} />

              <section className="mt-6" aria-labelledby="app-top">
                <h2 id="app-top" className="mb-1 text-16 font-semibold">{t('apps.top')}</h2>
                {app.top_findings.length === 0 ? (
                  <p className="m-0 text-15 text-ink-2">{t('apps.topEmpty')}</p>
                ) : (
                  <ol className="m-0 list-none border-t border-rule p-0 text-15">
                    {app.top_findings.map((f) => {
                      const due = dueShort(f.sla_due_date, now);
                      const targetQ = f.vulnerability_id
                        ? `cve:${f.vulnerability_id}`
                        : (f.rule_id ? `rule:${f.rule_id}` : (appQuerySlug ? `app:${appQuerySlug}` : `id:${f.id}`));
                      return (
                        <li key={f.id} className="flex items-center gap-3 border-b border-rule py-2">
                          <BandShape band={toBand(f.band)} size={14} />
                          <span className="w-9 text-end text-16 font-semibold tnum">{f.risk_score}</span>
                          <Link
                            to="/findings"
                            search={{ q: targetQ, sel: f.id }}
                            className="min-w-0 flex-1 truncate font-medium text-ink no-underline hover:underline"
                          >
                            {f.title}
                          </Link>
                          <span className={due.late ? 'font-semibold' : 'text-ink-2'}>{due.text}</span>
                        </li>
                      );
                    })}
                  </ol>
                )}
              </section>

              {app.scan_coverage && app.scan_coverage.length > 0 && <ScanCoverage rows={app.scan_coverage} />}

              <details className="mt-3">
                <summary id="app-coverage" className="cursor-pointer text-15 text-ink-2">{t('apps.coverage')}</summary>
                <p className="m-0 mb-2 mt-1 text-14 text-ink-2">{t('apps.coverageHelp')}</p>
                {app.coverage.length === 0 ? (
                  <EmptyState className="p-0 text-left" title={t('apps.coverageEmpty')} />
                ) : (
                  <Table aria-label={t('apps.coverage')}>
                    <THead>
                      <tr>
                        <Th>{t('apps.colAsset')}</Th>
                        <Th>{t('apps.colScanner')}</Th>
                        <Th align="end">{t('apps.colWhen')}</Th>
                      </tr>
                    </THead>
                    <TBody>
                      {app.coverage.map((c) => (
                        <Tr key={`${c.asset_id}-${c.scanner}`} className="h-9">
                          <Td className="font-mono text-14" title={c.asset}>{c.asset}</Td>
                          <Td>{c.scanner}</Td>
                          <Td align="end" className="text-ink-2" title={absoluteDate(c.last_scan)}>{shortAge(c.last_scan)}</Td>
                        </Tr>
                      ))}
                    </TBody>
                  </Table>
                )}
              </details>
            </TabsContent>

            <TabsContent value="cves" forceMount className="mt-4 data-[state=inactive]:hidden focus-visible:outline-none">
              <ApplicationCveMatrix appId={app.id} active={tab === 'cves'} />
              <PackageCheck appId={app.id} />
              <ChangesSection appId={app.id} onSelectFinding={(f) => setSelectedFinding(f)} />
            </TabsContent>

            <TabsContent value="sbom" forceMount className="mt-4 data-[state=inactive]:hidden focus-visible:outline-none">
              <ApplicationSBOMSection app={app} onSelectFinding={(f) => setSelectedFinding(f)} />
            </TabsContent>

            <TabsContent value="graph" forceMount className="mt-4 data-[state=inactive]:hidden focus-visible:outline-none">
              <ApplicationDependencyGraphSection app={app} active={tab === 'graph'} />
            </TabsContent>

            <TabsContent value="licenses" forceMount className="mt-4 data-[state=inactive]:hidden focus-visible:outline-none">
              <ApplicationLicensesSection app={app} />
            </TabsContent>

            <TabsContent value="attest" forceMount className="mt-4 data-[state=inactive]:hidden focus-visible:outline-none">
              <ApplicationAttestSection app={app} />
              <ApplicationProvenanceSection app={app} />
            </TabsContent>

            <TabsContent value="sources" className="mt-4 focus-visible:outline-none">
              <ApplicationSourcesSection app={app} />
            </TabsContent>

            <TabsContent value="builds" className="mt-4 focus-visible:outline-none">
              <GateVerdicts application={app.id} />
            </TabsContent>

            <TabsContent value="ownership" className="mt-4 focus-visible:outline-none">
              <ApplicationOwnershipSection key={app.id} app={app} />
            </TabsContent>

            <TabsContent value="settings" className="mt-4 focus-visible:outline-none">
              <ApplicationSettingsSection key={app.id} app={app} />
            </TabsContent>
          </Tabs>
        </section>

        {selectedFinding && (
          <FindingDetailModal change={selectedFinding} onClose={() => setSelectedFinding(null)} />
        )}
      </article>
    </div>
  );
}

/** The application over time (D93), with its posture score and its components day by day. */
function RiskOverTime({ app, slug }: { app: ApplicationPage; slug: string }) {
  const { t } = useTranslation();
  const id = app.id;
  const [days, setDays] = useState(90);
  const q = useQuery({ queryKey: qk.applications.trend(id, days), queryFn: ({ signal }) => getApplicationTrend(id, days, signal), retry: false });
  return (
    <>
      <RiskCharts query={q} days={days} onDays={setDays} scope={`app:${slug} `}>
        <PostureOverTime appId={id} days={days} />
        <section aria-labelledby="app-deadlines">
          <h2 id="app-deadlines" className="mb-1 text-16 font-semibold">{t('apps.deadlines')}</h2>
          <p className="m-0 mb-2 text-15">
            {app.sla.adherence === undefined ? t('apps.noDeadlines') : t('apps.adherence', { percent: Math.round(app.sla.adherence * 100) })}
          </p>
          <DeadlineBar within={app.sla.within} late={app.sla.late} breached={app.sla.breached} />
        </section>
        <section aria-labelledby="app-mttr">
          <h2 id="app-mttr" className="mb-2 text-16 font-semibold">{t('charts.mttr')}</h2>
          <TimeToFix rows={app.mttr} />
        </section>
      </RiskCharts>
      <ComponentsOverTime id={id} days={days} />
    </>
  );
}

/** Linked CVSS × EPSS scatter plot, top vulnerable package bars, and package-grouped CVE table for one application. */
function ApplicationCveMatrix({ appId, active }: { appId: string; active: boolean }) {
  const { t } = useTranslation();
  const [selectedPkg, setSelectedPkg] = useState<string | null>(null);
  const [hoveredPkg, setHoveredPkg] = useState<string | null>(null);
  const [showChart, setShowChart] = useState<boolean>(() => {
    try {
      const v = window.localStorage.getItem('rampart.cveMatrix.show');
      return v === null ? true : v === '1';
    } catch {
      return true;
    }
  });
  const [layout, setLayout] = useState<MatrixLayout>(() => {
    try {
      const v = window.localStorage.getItem('rampart.cveMatrix.layout');
      return v === 'left' || v === 'top' || v === 'right' ? v : 'right';
    } catch {
      return 'right';
    }
  });

  const toggleChart = (next: boolean) => {
    setShowChart(next);
    try { window.localStorage.setItem('rampart.cveMatrix.show', next ? '1' : '0'); } catch { /* ignore */ }
  };
  const changeLayout = (next: MatrixLayout) => {
    setLayout(next);
    try { window.localStorage.setItem('rampart.cveMatrix.layout', next); } catch { /* ignore */ }
  };

  const matrix = useQuery({
    queryKey: qk.vulnerabilities.matrix({ applicationId: appId, limit: 500 }),
    queryFn: ({ signal }) => getVulnerabilityMatrix({ applicationId: appId, limit: 500, signal }),
    enabled: active,
    staleTime: 60_000,
    retry: false,
  });
  const one = usePackageMatrix({ applicationId: appId }, active ? matrix.data : undefined, selectedPkg);
  if (!active) return null;
  if (matrix.isPending || matrix.isError) {
    return (
      <CvssEpssMatrixSection
        data={matrix.data}
        isPending={matrix.isPending}
        error={matrix.isError ? matrix.error : undefined}
        onRetry={() => void matrix.refetch()}
        selectedPkg={selectedPkg}
        onSelectPkg={setSelectedPkg}
        hoveredPkg={hoveredPkg}
        onHoverPkg={setHoveredPkg}
        layout={layout}
        onLayoutChange={changeLayout}
      />
    );
  }
  if (!matrix.data || matrix.data.points.length === 0) return null;
  const sideActive = showChart && (layout === 'left' || layout === 'right');
  return (
    <div className="mb-6">
      <div className="mb-3 flex flex-wrap items-center gap-4">
        <label className="flex min-h-6 items-center gap-2 text-15">
          <input type="checkbox" checked={showChart} onChange={(e) => toggleChart(e.target.checked)} />
          {t('vulnerabilities.matrixShowChart')}
        </label>
      </div>
      <div
        className={cn(
          sideActive && 'grid grid-cols-1 items-start gap-5',
          sideActive && layout === 'left' && 'xl:grid-cols-[368px_minmax(0,1fr)] 2xl:grid-cols-[430px_minmax(0,1fr)]',
          sideActive && layout === 'right' && 'xl:grid-cols-[minmax(0,1fr)_368px] 2xl:grid-cols-[minmax(0,1fr)_430px]',
        )}
      >
        {showChart && (
          <div className={cn(sideActive && 'xl:sticky xl:top-4 xl:max-h-[calc(100dvh-96px)] xl:overflow-y-auto', sideActive && layout === 'right' && 'xl:order-2')}>
            <CvssEpssMatrixSection
              data={matrix.data}
              selectedPkg={selectedPkg}
              onSelectPkg={setSelectedPkg}
              hoveredPkg={hoveredPkg}
              onHoverPkg={setHoveredPkg}
              layout={layout}
              onLayoutChange={changeLayout}
            />
          </div>
        )}
        <div className={cn('min-w-0 overflow-x-auto', showChart && !sideActive && 'mt-4', sideActive && layout === 'right' && 'xl:order-1')}>
          <PackageMatrixTable
            matrix={matrix.data}
            one={one}
            onClearPkg={showChart ? undefined : () => setSelectedPkg(null)}
            selectedPkg={selectedPkg}
            hoveredPkg={hoveredPkg}
            onHoverPkg={setHoveredPkg}
            hideApplication
          />
        </div>
      </div>
    </div>
  );
}
