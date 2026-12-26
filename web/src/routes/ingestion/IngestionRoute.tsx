import { IconCluster, IconFeeds, IconGate, IconIngestion } from '@/components/icons';
import { PageTitle } from '@/app/PageTitle';
import { useEffect, useMemo, useState } from 'react';
import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { useNavigate } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { getRun, listRuns, qk, toProblem } from '@/api';
import type { RunRow } from '@/api/types';
import {
  Button,
  CommandLine,
  EmptyState,
  ProblemMessage,
  SidePane,
  Skeleton,
  Table,
  TBody,
  Td,
  Th,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  THead,
  Tr,
} from '@/components';
import { RunInspector } from '@/features/run-inspector/RunInspector';
import { GateVerdicts } from '@/features/gate/GateVerdicts';
import { ClusterSourcesView } from './ClusterSourcesView';
import { StorageReportsView } from './StorageReportsView';
import { UploadDialog } from './UploadDialog';
import { cn } from '@/lib/cn';
import { absoluteDateTime, shortId, workloadText } from '@/lib/format';

// What a narrow list leaves out; the details of a run say all of it.
const HIDE_NARROW = '@max-[731px]/list:hidden';
const HIDE_NARROWER = '@max-[594px]/list:hidden';

type Tab = 'runs' | 'storage' | 'cluster' | 'gate';
const PANEL = 'flex min-h-0 flex-1 flex-col data-[state=inactive]:hidden';

export interface IngestionSearch {
  sel?: string;
  /** Without it: the runs. */
  tab?: 'storage' | 'cluster' | 'gate';
}

/** Where a run came from, as one short line: the machine, the workload of a cluster, or repository and branch, else the image, else the scanner. */
function sourceText(r: RunRow): string {
  const c = r.context;
  if (c.hostname) return c.hostname;
  if (c.cluster_report) return workloadText(c.cluster_report.workload);
  if (c.repository) return [c.repository, c.branch ?? r.track].filter(Boolean).join(' @ ');
  return c.image_ref || c.image_digest || r.scanners.join(', ') || r.scanner_family;
}

function foundText(r: RunRow): string {
  if (r.status === 'failed') return 'Nothing was read';
  if (r.ephemeral) return `${r.stats.created} new`;
  return `${r.stats.created} new, ${r.stats.closed} closed`;
}

/** Ingest runs, newest first, with the selected run docked on the right (docs/13, the ingest run page). */
export function IngestionRoute({ search }: { search: IngestionSearch }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [uploadOpen, setUploadOpen] = useState(false);
  const tab: Tab = search.tab ?? 'runs';
  useEffect(() => {
    document.title = `${t('ingestion.title')} - Rampart`;
  }, [t]);
  const selectedId = search.sel;

  const query = useInfiniteQuery({
    queryKey: qk.runs.list(),
    queryFn: ({ pageParam, signal }) => listRuns({ cursor: pageParam || undefined, signal }),
    initialPageParam: '',
    getNextPageParam: (last) => last.nextCursor || undefined,
    retry: (n, err) => toProblem(err).status >= 500 && n < 1,
    // A run in progress changes under the reader: the `ingests` stream event refetches it (useLiveEvents), and the
    // stream's own fallback polls while it is down, so this page does not poll on its own (docs/51 step 3.3).
  });
  const rows = useMemo(() => query.data?.pages.flatMap((p) => p.items) ?? [], [query.data]);
  const inList = rows.find((r) => r.id === selectedId);
  // A deep link to a run older than the loaded pages: ask for it directly.
  const direct = useQuery({
    queryKey: qk.runs.one(selectedId ?? ''),
    queryFn: ({ signal }) => getRun(selectedId ?? '', signal),
    enabled: !!selectedId && !inList && query.isSuccess,
    retry: false,
  });
  const selected = inList ?? direct.data;
  const select = (id: string | undefined) => void navigate({ to: '/ingestion', search: { sel: id }, replace: true });

  let list: React.ReactNode;
  if (query.isPending) {
    list = (
      <div className="flex-1 overflow-hidden" aria-busy="true" aria-label={t('common.loading')}>
        {Array.from({ length: 8 }, (_, i) => (
          <div key={i} className="flex h-[53px] items-center gap-3 border-b border-rule px-3">
            <Skeleton className="h-2.5 w-24" />
            <Skeleton className="h-3 flex-1" />
          </div>
        ))}
      </div>
    );
  } else if (query.isError) {
    list = (
      <div className="p-4">
        <ProblemMessage problem={toProblem(query.error)} title={t('ingestion.loadFailed')} onRetry={() => void query.refetch()} />
      </div>
    );
  } else if (rows.length === 0) {
    list = (
      <EmptyState
        title={t('ingestion.emptyTitle')}
        action={
          <div className="flex flex-col items-center gap-2">
            <Button variant="secondary" onClick={() => setUploadOpen(true)}>
              {t('ingestion.uploadButton')}
            </Button>
            <CommandLine command={t('ingestion.emptyCommand')} />
          </div>
        }
      >
        {t('ingestion.emptyBody')}
      </EmptyState>
    );
  } else {
    const tabbable = selectedId && rows.some((r) => r.id === selectedId) ? selectedId : rows[0]?.id;
    list = (
      <div className="min-h-0 flex-1 overflow-auto">
        <Table role="grid" aria-label={t('ingestion.tableLabel')} aria-rowcount={rows.length}>
          <colgroup>
            <col className={cn('w-[110px]', HIDE_NARROW)} />
            <col />
            <col className="w-[194px]" />
            <col className={cn('w-[151px]', HIDE_NARROW)} />
            <col className={cn('w-[206px]', HIDE_NARROWER)} />
          </colgroup>
          <THead className="sticky top-0 z-10">
            <tr role="row">
              <Th className={HIDE_NARROW}>{t('ingestion.colRun')}</Th>
              <Th>{t('ingestion.colSource')}</Th>
              <Th>{t('ingestion.colStatus')}</Th>
              <Th className={HIDE_NARROW}>{t('ingestion.colFound')}</Th>
              <Th align="end" className={HIDE_NARROWER}>{t('ingestion.colWhen')}</Th>
            </tr>
          </THead>
          <TBody>
            {rows.map((r, i) => {
              const selectedRow = r.id === selectedId;
              return (
                <Tr
                  key={r.id}
                  data-row-id={r.id}
                  aria-rowindex={i + 2}
                  selected={selectedRow}
                  tabIndex={r.id === tabbable ? 0 : -1}
                  className="h-[53px] cursor-default align-middle focus-visible:outline-offset-[-2px]"
                  onClick={() => select(r.id)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      select(r.id);
                    }
                  }}
                >
                  <Td className={cn('py-0 font-mono text-14', HIDE_NARROW, selectedRow && 'shadow-[inset_3px_0_0_var(--accent)]')} title={r.id}>
                    {shortId(r.id)}
                  </Td>
                  <Td className={cn('py-0', selectedRow && '@max-[731px]/list:shadow-[inset_3px_0_0_var(--accent)]')}>
                    <span className="block truncate font-medium">{sourceText(r)}</span>
                    <span className="block truncate text-13 leading-4 text-ink-2">
                      {[r.scanners.join(', '), r.context.commit?.slice(0, 7), r.ephemeral ? t('ingestion.pullRequest') : '']
                        .filter(Boolean)
                        .join(', ')}
                    </span>
                  </Td>
                  <Td className={cn(r.status === 'failed' && 'font-semibold')}>{t(`ingestion.status.${r.status}`)}</Td>
                  <Td className={cn('text-ink-2', HIDE_NARROW)}>{foundText(r)}</Td>
                  <Td align="end" className={cn('text-ink-2 whitespace-nowrap font-mono text-14', HIDE_NARROWER)} title={r.created_at ? new Date(r.created_at).toISOString() : ''}>
                    {absoluteDateTime(r.created_at)}
                  </Td>
                </Tr>
              );
            })}
          </TBody>
        </Table>
        <div className="px-3 py-3 text-14 text-ink-2" aria-live="polite">
          {query.hasNextPage ? (
            <Button onClick={() => void query.fetchNextPage()} disabled={query.isFetchingNextPage}>
              {query.isFetchingNextPage ? t('ingestion.loadingMore') : t('ingestion.loadMore')}
            </Button>
          ) : (
            t('ingestion.reachedEnd')
          )}
        </div>
      </div>
    );
  }

  return (
    <Tabs value={tab} onValueChange={(v) => void navigate({ to: '/ingestion', search: v === 'runs' ? {} : { tab: v as IngestionSearch['tab'] }, replace: true })} className="flex h-full min-h-0 flex-col">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rule px-4 py-2">
        <div className="flex min-w-0 max-w-full flex-wrap items-center gap-x-6 gap-y-1">
          <PageTitle nav="ingestion">{t('ingestion.title')}</PageTitle>
          <TabsList label={t('ingestion.title')}>
            <TabsTrigger value="runs" icon={IconIngestion}>{t('ingestion.tabRuns')}</TabsTrigger>
            <TabsTrigger value="storage" icon={IconFeeds}>{t('ingestion.tabStorage')}</TabsTrigger>
            <TabsTrigger value="cluster" icon={IconCluster}>{t('ingestion.tabCluster')}</TabsTrigger>
            <TabsTrigger value="gate" icon={IconGate}>{t('gate.tab')}</TabsTrigger>
          </TabsList>
        </div>
        <Button variant="secondary" onClick={() => setUploadOpen(true)}>
          {t('ingestion.uploadButton')}
        </Button>
      </div>

      <TabsContent value="cluster" className={PANEL}><ClusterSourcesView /></TabsContent>
      <TabsContent value="gate" className={cn(PANEL, 'overflow-y-auto px-4 py-4')}><GateVerdicts /></TabsContent>
      <TabsContent value="storage" className={PANEL}><StorageReportsView /></TabsContent>
      <TabsContent value="runs" className={cn(PANEL, 'tablet:flex-row')}>
        <section aria-label={t('ingestion.title')} className="@container/list flex min-h-0 min-w-0 flex-1 basis-3/5 flex-col tablet:basis-auto">
          {list}
        </section>
        {selectedId && (
          <SidePane label={t('ingestion.inspector')} rowId={selectedId} onClose={() => select(undefined)}>
            <RunInspector run={selected} loading={query.isPending || direct.isFetching} />
          </SidePane>
        )}
      </TabsContent>
      <UploadDialog open={uploadOpen} onOpenChange={setUploadOpen} />
    </Tabs>
  );
}
