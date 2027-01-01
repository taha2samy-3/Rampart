import { PageTitle } from '@/app/PageTitle';
import { useEffect, useState } from 'react';
import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { getVulnerabilityMatrix, listVulnerabilities, qk, toProblem } from '@/api';
import type { VulnerabilitySummary } from '@/api/types';
import { BAND_LABEL, BandShape, Button, EmptyState, Input, ProblemMessage, Skeleton, Table, Tabs, TabsContent, TabsList, TabsTrigger, TBody, Td, Th, THead, Tr } from '@/components';
import { IconPackage, IconVulnerabilities } from '@/components/icons';
import { CvssEpssMatrixSection, packageKeyOf, PackageMatrixTable, usePackageMatrix, type MatrixLayout } from '@/features/cve-matrix';
import { cn } from '@/lib/cn';
import { formatProbability } from '@/lib/format';

const SHOW_CHART_KEY = 'rampart.cveMatrix.show';
const CHART_LAYOUT_KEY = 'rampart.cveMatrix.layout';

function readBoolPref(key: string, fallback: boolean): boolean {
  try {
    const v = window.localStorage.getItem(key);
    return v === null ? fallback : v === '1';
  } catch {
    return fallback;
  }
}

function readLayoutPref(): MatrixLayout {
  try {
    const v = window.localStorage.getItem(CHART_LAYOUT_KEY);
    return v === 'left' || v === 'top' || v === 'right' ? v : 'right';
  } catch {
    return 'right';
  }
}

/** The vulnerabilities of the open findings. The server counts them over all findings: a page of findings is not enough to count from. */
export function VulnerabilitiesRoute() {
  const { t } = useTranslation();
  const [draft, setDraft] = useState('');
  const [search, setSearch] = useState('');
  const [kev, setKev] = useState(false);
  const [tab, setTab] = useState<'grouped' | 'package'>('grouped');
  const [selectedPkg, setSelectedPkg] = useState<string | null>(null);
  const [hoveredPkg, setHoveredPkg] = useState<string | null>(null);
  const [hoveredVuln, setHoveredVuln] = useState<string | null>(null);
  const [showChart, setShowChart] = useState<boolean>(() => readBoolPref(SHOW_CHART_KEY, true));
  const [chartLayout, setChartLayout] = useState<MatrixLayout>(readLayoutPref);

  useEffect(() => {
    document.title = `${t('nav.vulnerabilities')} - Rampart`;
  }, [t]);
  useEffect(() => {
    const id = setTimeout(() => setSearch(draft.trim()), 250);
    return () => clearTimeout(id);
  }, [draft]);

  const toggleChart = (next: boolean) => {
    setShowChart(next);
    try { window.localStorage.setItem(SHOW_CHART_KEY, next ? '1' : '0'); } catch { /* ignore */ }
  };
  const changeLayout = (next: MatrixLayout) => {
    setChartLayout(next);
    try { window.localStorage.setItem(CHART_LAYOUT_KEY, next); } catch { /* ignore */ }
  };

  const q = useInfiniteQuery({
    queryKey: qk.vulnerabilities.list(search, kev),
    queryFn: ({ pageParam, signal }) => listVulnerabilities({ q: search, kev, cursor: pageParam || undefined, signal }),
    initialPageParam: '',
    getNextPageParam: (last) => last.nextCursor || undefined,
  });
  const matrix = useQuery({
    queryKey: qk.vulnerabilities.matrix({ q: search, kev, limit: 500 }),
    queryFn: ({ signal }) => getVulnerabilityMatrix({ q: search, kev, limit: 500, signal }),
    staleTime: 60_000,
    retry: false,
  });
  const one = usePackageMatrix({ q: search, kev }, matrix.data, selectedPkg);
  const rows = q.data?.pages.flatMap((p) => p.items) ?? [];
  const filtered = search !== '' || kev;
  const hasMatrix = Boolean(matrix.data && matrix.data.points.length > 0);
  const isSide = chartLayout === 'left' || chartLayout === 'right';
  const sideActive = showChart && isSide && (hasMatrix || (matrix.isPending && !q.isError && rows.length > 0));

  const pairs = one
    ? one.data?.total_points
    : selectedPkg
      ? matrix.data?.points.filter((p) => packageKeyOf(p) === selectedPkg).length
      : matrix.data?.total_points;

  const handleSelectPkg = (key: string | null) => {
    setSelectedPkg(key);
    if (key !== null) setTab('package');
  };

  const chartNode = showChart ? (
    <CvssEpssMatrixSection
      data={matrix.data}
      isPending={matrix.isPending && !q.isError && rows.length > 0}
      error={matrix.isError && !q.isError ? matrix.error : undefined}
      onRetry={() => void matrix.refetch()}
      selectedPkg={selectedPkg}
      onSelectPkg={handleSelectPkg}
      hoveredPkg={hoveredPkg}
      onHoverPkg={setHoveredPkg}
      hoveredVuln={hoveredVuln}
      layout={chartLayout}
      onLayoutChange={changeLayout}
    />
  ) : null;

  return (
    <div className="h-full min-h-0 overflow-auto p-4 sm:p-6">
      <PageTitle nav="vulnerabilities">{t('nav.vulnerabilities')}</PageTitle>
      <p className="m-0 mt-1 max-w-[72ch] text-15 text-ink-2">{t('vulnerabilities.subtitle')}</p>

      <div role="search" aria-label={t('vulnerabilities.searchForm')} className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-2">
        <Input
          type="search"
          aria-label={t('vulnerabilities.search')}
          placeholder={t('vulnerabilities.search')}
          maxLength={200}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          className="w-[320px] max-w-full"
        />
        <label className="flex min-h-6 items-center gap-2 text-15">
          <input type="checkbox" checked={kev} onChange={(e) => setKev(e.target.checked)} />
          {t('vulnerabilities.onlyExploited')}
        </label>
        <label className="flex min-h-6 items-center gap-2 text-15">
          <input type="checkbox" checked={showChart} onChange={(e) => toggleChart(e.target.checked)} />
          {t('vulnerabilities.matrixShowChart')}
        </label>
        <span role="status" className="text-15 text-ink-2">
          {q.data && t('vulnerabilities.count', { count: q.data.pages[0]?.total ?? 0 })}
        </span>
      </div>

      <div
        className={cn(
          sideActive && 'mt-4 grid grid-cols-1 items-start gap-5',
          sideActive && chartLayout === 'left' && 'xl:grid-cols-[368px_minmax(0,1fr)] 2xl:grid-cols-[430px_minmax(0,1fr)]',
          sideActive && chartLayout === 'right' && 'xl:grid-cols-[minmax(0,1fr)_368px] 2xl:grid-cols-[minmax(0,1fr)_430px]',
        )}
      >
        {showChart && (
          <div className={cn(sideActive && 'xl:sticky xl:top-0 xl:max-h-[calc(100dvh-96px)] xl:overflow-y-auto', sideActive && chartLayout === 'right' && 'xl:order-2')}>
            {chartNode}
          </div>
        )}

        <div className={cn('min-w-0', sideActive && chartLayout === 'right' && 'xl:order-1')}>
          <Tabs value={tab} onValueChange={(v) => setTab(v as 'grouped' | 'package')} className={cn(!sideActive && 'mt-4')}>
            <TabsList label={t('vulnerabilities.table')}>
              <TabsTrigger value="grouped" icon={IconVulnerabilities}>{t('vulnerabilities.tabGrouped')}</TabsTrigger>
              <TabsTrigger value="package" icon={IconPackage}>
                {t('vulnerabilities.tabByPackage')}
                {pairs ? ` (${pairs})` : ''}
              </TabsTrigger>
            </TabsList>

            <TabsContent value="grouped" className="mt-3 overflow-x-auto focus-visible:outline-none">
              {q.isPending && <div aria-busy="true" aria-label={t('common.loading')}><Skeleton className="h-40" /></div>}
              {q.isError && <ProblemMessage problem={toProblem(q.error)} title={t('vulnerabilities.loadFailed')} onRetry={() => void q.refetch()} />}
              {q.data && rows.length === 0 && (
                <EmptyState className="p-0" title={t(filtered ? 'vulnerabilities.noMatch' : 'vulnerabilities.empty')}>
                  {t(filtered ? 'vulnerabilities.noMatchBody' : 'vulnerabilities.emptyBody')}
                </EmptyState>
              )}
              {rows.length > 0 && (
                <Table stack aria-label={t('vulnerabilities.table')} className="min-w-[1060px]">
                  <colgroup>
                    <col /><col className="w-[116px]" /><col className="w-[76px]" /><col className="w-[82px]" /><col className="w-[106px]" />
                    <col className="w-[116px]" /><col className="w-[116px]" /><col className="w-[82px]" /><col className="w-[126px]" />
                  </colgroup>
                  <THead>
                    <tr>
                      <Th>{t('vulnerabilities.vulnerability')}</Th>
                      <Th>{t('vulnerabilities.severity')}</Th>
                      <Th align="end">{t('vulnerabilities.score')}</Th>
                      <Th align="end">{t('vulnerabilities.cvss')}</Th>
                      <Th align="end">{t('vulnerabilities.epss')}</Th>
                      <Th>{t('vulnerabilities.exploited')}</Th>
                      <Th align="end">{t('vulnerabilities.applications')}</Th>
                      <Th align="end">{t('vulnerabilities.assets')}</Th>
                      <Th align="end">{t('vulnerabilities.open')}</Th>
                    </tr>
                  </THead>
                  <TBody>
                    {rows.map((v) => (
                      <Row
                        key={v.id}
                        v={v}
                        highlighted={hoveredVuln === v.id}
                        onHover={(id) => setHoveredVuln(id)}
                      />
                    ))}
                  </TBody>
                </Table>
              )}
              {q.hasNextPage && (
                <div className="mt-3">
                  <Button loading={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>{t('vulnerabilities.more')}</Button>
                </div>
              )}
            </TabsContent>

            <TabsContent value="package" className="mt-3 overflow-x-auto focus-visible:outline-none">
              {matrix.isPending && <div aria-busy="true" aria-label={t('common.loading')}><Skeleton className="h-40" /></div>}
              {matrix.isError && <ProblemMessage problem={toProblem(matrix.error)} title={t('vulnerabilities.matrixLoadFailed')} onRetry={() => void matrix.refetch()} />}
              {matrix.data && (
                <PackageMatrixTable
                  matrix={matrix.data}
                  one={one}
                  onClearPkg={showChart && hasMatrix ? undefined : () => setSelectedPkg(null)}
                  selectedPkg={selectedPkg}
                  hoveredPkg={hoveredPkg}
                  onHoverPkg={setHoveredPkg}
                />
              )}
            </TabsContent>
          </Tabs>
        </div>
      </div>
    </div>
  );
}

function Row({ v, highlighted, onHover }: { v: VulnerabilitySummary; highlighted: boolean; onHover: (id: string | null) => void }) {
  const { t } = useTranslation();
  return (
    <Tr
      className={cn('h-[53px] transition-colors', highlighted && 'bg-chrome')}
      onMouseEnter={() => onHover(v.id)}
      onMouseLeave={() => onHover(null)}
    >
      <Td title={v.title}>
        <Link to="/vulnerabilities/$id" params={{ id: v.id }} className="block truncate font-mono text-15 text-accent no-underline hover:underline">{v.id}</Link>
        {v.title !== v.id && <span className="block truncate text-14 text-ink-2">{v.title}</span>}
      </Td>
      <Td><span className="flex items-center gap-1.5"><BandShape band={v.severity} />{BAND_LABEL[v.severity]}</span></Td>
      <Td align="end" className="tnum">{v.risk_score}</Td>
      <Td align="end" className="tnum">{v.cvss_score === undefined ? <span className="text-ink-2">{t('vulnerabilities.cvssUnknown')}</span> : v.cvss_score.toFixed(1)}</Td>
      <Td align="end" className="tnum">{v.epss_score === undefined ? <span className="text-ink-2">{t('vulnerabilities.epssUnknown')}</span> : formatProbability(v.epss_score)}</Td>
      <Td>{v.kev ? <span className="font-semibold">{t('vulnerabilities.inKev')}</span> : <span className="text-ink-2">{t('vulnerabilities.notInKev')}</span>}</Td>
      <Td align="end" className="tnum">{v.applications}</Td>
      <Td align="end" className="tnum">{v.assets}</Td>
      <Td align="end" className="tnum">
        <Link
          to="/findings"
          search={{ q: `cve:${v.id} state:open,under_investigation,affected` }}
          aria-label={t('vulnerabilities.seeFindings', { count: v.open_findings, id: v.id })}
          className="inline-flex min-h-6 items-center text-accent no-underline hover:underline"
        >
          {v.open_findings}
        </Link>
      </Td>
    </Tr>
  );
}
