import { PageTitle } from '@/app/PageTitle';
import { useEffect, useState } from 'react';
import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { getVulnerabilityMatrix, listVulnerabilities, qk, toProblem } from '@/api';
import type { VulnerabilitySummary } from '@/api/types';
import { BAND_LABEL, BandShape, Button, EmptyState, Input, ProblemMessage, Skeleton, Table, Tabs, TabsContent, TabsList, TabsTrigger, TBody, Td, Th, THead, Tr } from '@/components';
import { IconPackage, IconVulnerabilities } from '@/components/icons';
import { CvssEpssMatrixSection, PackageMatrixTable } from '@/features/cve-matrix';
import { formatProbability } from '@/lib/format';

/** The vulnerabilities of the open findings. The server counts them over all findings: a page of findings is not enough to count from. */
export function VulnerabilitiesRoute() {
  const { t } = useTranslation();
  const [draft, setDraft] = useState('');
  const [search, setSearch] = useState('');
  const [kev, setKev] = useState(false);
  const [tab, setTab] = useState<'grouped' | 'package'>('grouped');
  const [selectedPkg, setSelectedPkg] = useState<string | null>(null);
  const [hoveredPkg, setHoveredPkg] = useState<string | null>(null);

  useEffect(() => {
    document.title = `${t('nav.vulnerabilities')} - Rampart`;
  }, [t]);
  useEffect(() => {
    const id = setTimeout(() => setSearch(draft.trim()), 250);
    return () => clearTimeout(id);
  }, [draft]);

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
  const rows = q.data?.pages.flatMap((p) => p.items) ?? [];
  const filtered = search !== '' || kev;

  const handleSelectPkg = (key: string | null) => {
    setSelectedPkg(key);
    if (key !== null) setTab('package');
  };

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
        <span role="status" className="text-15 text-ink-2">
          {q.data && t('vulnerabilities.count', { count: q.data.pages[0]?.total ?? 0 })}
        </span>
      </div>

      <CvssEpssMatrixSection
        data={matrix.data}
        isPending={matrix.isPending && !q.isError && rows.length > 0}
        error={matrix.isError && !q.isError ? matrix.error : undefined}
        onRetry={() => void matrix.refetch()}
        selectedPkg={selectedPkg}
        onSelectPkg={handleSelectPkg}
        hoveredPkg={hoveredPkg}
        onHoverPkg={setHoveredPkg}
      />

      <Tabs value={tab} onValueChange={(v) => setTab(v as 'grouped' | 'package')} className="mt-4">
        <TabsList label={t('vulnerabilities.table')}>
          <TabsTrigger value="grouped" icon={IconVulnerabilities}>{t('vulnerabilities.tabGrouped')}</TabsTrigger>
          <TabsTrigger value="package" icon={IconPackage}>
            {t('vulnerabilities.tabByPackage')}
            {matrix.data && matrix.data.points.length > 0 ? ` (${selectedPkg ? matrix.data.points.filter((p) => (p.purl_base || p.package || '') === selectedPkg).length : matrix.data.points.length})` : ''}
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
              <TBody>{rows.map((v) => <Row key={v.id} v={v} />)}</TBody>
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
              points={matrix.data.points}
              selectedPkg={selectedPkg}
              hoveredPkg={hoveredPkg}
              onHoverPkg={setHoveredPkg}
            />
          )}
        </TabsContent>
      </Tabs>
    </div>
  );
}

function Row({ v }: { v: VulnerabilitySummary }) {
  const { t } = useTranslation();
  return (
    <Tr className="h-[53px]">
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
