import { PageTitle } from '@/app/PageTitle';
import { useEffect, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { listApplications, qk, toProblem } from '@/api';
import type { AppSummary } from '@/api/types';
import { BandMixBar, BandShape, BAND_TEXT_CLASS, EmptyState, ProblemMessage, ScoreBar, Select, Skeleton, Table, TBody, Td, Th, THead, Tr } from '@/components';
import { groupByRepository, openText, whereText, worstBand } from '@/lib/apps';
import { cn } from '@/lib/cn';
import { absoluteDate, shortAge } from '@/lib/format';
import { AppSummaryCard, FloatingSummaryCard } from './SummaryCards';
import { UnitsTable } from './UnitsTable';
import { UnitsTree } from './UnitsTree';

export interface ApplicationsSearch {
  group?: 'repository' | 'unit';
  view?: 'table' | 'tree';
}

/**
 * Applications, the riskiest first (docs/13). A row opens the application page. An application of type repo is one
 * branch, so a repository can be several rows: they can be grouped by repository (AB5, D205). By business unit, the rows are the
 * units of the organisation instead (D244).
 */
export function ApplicationsRoute({ search }: { search: ApplicationsSearch }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  useEffect(() => {
    document.title = `${t('apps.title')} - Rampart`;
  }, [t]);
  const q = useQuery({ queryKey: qk.applications.list(), queryFn: ({ signal }) => listApplications(signal) });
  const rows = q.data ?? [];
  const [hoveredAppId, setHoveredAppId] = useState<string | null>(null);
  const closeTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const showApp = (id: string) => {
    if (closeTimer.current) {
      clearTimeout(closeTimer.current);
      closeTimer.current = null;
    }
    setHoveredAppId(id);
  };
  const scheduleHideApp = () => {
    if (closeTimer.current) clearTimeout(closeTimer.current);
    closeTimer.current = setTimeout(() => setHoveredAppId(null), 120);
  };
  const keepAppOpen = () => {
    if (closeTimer.current) {
      clearTimeout(closeTimer.current);
      closeTimer.current = null;
    }
  };
  useEffect(() => () => {
    if (closeTimer.current) {
      clearTimeout(closeTimer.current);
      closeTimer.current = null;
    }
  }, []);
  // one scale for every row, so the bars compare across applications (D93)
  const grouped = search.group === 'repository';
  const maxOpen = Math.max(1, ...rows.map((a) => a.open.critical + a.open.high + a.open.medium + a.open.low));
  const hoveredApp = search.group !== 'unit' && hoveredAppId ? rows.find((a) => a.id === hoveredAppId) ?? null : null;

  const open = (id: string) => void navigate({ to: '/applications/$id', params: { id } });

  const hasRepos = rows.some((a) => a.repository);
  let body: React.ReactNode;
  if (search.group === 'unit') {
    body = search.view === 'tree' ? <UnitsTree /> : <UnitsTable />;
  } else if (q.isPending) {
    body = (
      <div aria-busy="true" aria-label={t('common.loading')}>
        {Array.from({ length: 6 }, (_, i) => (
          <div key={i} className="flex h-[53px] items-center gap-3 border-b border-rule px-3">
            <Skeleton className="h-3 flex-1" />
          </div>
        ))}
      </div>
    );
  } else if (q.isError) {
    body = <div className="p-4"><ProblemMessage problem={toProblem(q.error)} title={t('apps.loadFailed')} onRetry={() => void q.refetch()} /></div>;
  } else if (rows.length === 0) {
    body = <EmptyState title={t('apps.emptyTitle')}>{t('apps.emptyBody')}</EmptyState>;
  } else {
    body = (
      <Table role="grid" aria-label={t('apps.tableLabel')}>
        <colgroup>
          <col />
          <col className="w-[274px] @max-[800px]/list:hidden" />
          <col className="w-[194px] @max-[594px]/list:w-[98px]" />
          <col className="w-[126px] @max-[594px]/list:hidden" />
          <col className="w-[133px]" />
        </colgroup>
        <THead className="sticky top-0 z-10">
          <tr role="row">
            <Th>{t('apps.colApp')}</Th>
            <Th className="@max-[800px]/list:hidden">{t('apps.colOpen')}</Th>
            <Th>{t('apps.colRisk')}</Th>
            <Th align="end" className="@max-[594px]/list:hidden">{t('apps.colBreached')}</Th>
            <Th align="end">{t('apps.colScan')}</Th>
          </tr>
        </THead>
        {grouped ? (
          groupByRepository(rows).map((g) => (
            <TBody key={g.repository}>
              <tr role="row" className="border-b border-rule bg-chrome">
                <th scope="rowgroup" colSpan={5} className="px-3 py-1.5 text-start text-14 font-medium text-ink">
                  <span className={g.repository ? 'font-mono' : undefined}>{g.repository || t('apps.notARepo')}</span>
                  <span className="ms-2 font-normal text-ink-2">
                    {g.repository ? `${t('apps.repoBranches', { count: g.apps.length })}, ` : ''}
                    {openText(g.open, t) || t('apps.noOpen')}
                  </span>
                </th>
              </tr>
              {g.apps.map((a) => (
                <AppRow key={a.id} app={a} maxOpen={maxOpen} onOpen={() => open(a.id)} onHover={() => showApp(a.id)} onLeave={scheduleHideApp} />
              ))}
            </TBody>
          ))
        ) : (
          <TBody>
            {rows.map((a) => (
              <AppRow key={a.id} app={a} maxOpen={maxOpen} onOpen={() => open(a.id)} onHover={() => showApp(a.id)} onLeave={scheduleHideApp} />
            ))}
          </TBody>
        )}
      </Table>
    );
  }
  return (
    <div className="@container/list flex h-full min-h-0 flex-col">
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 border-b border-rule px-4 py-2">
        <PageTitle nav="applications">{t('apps.title')}</PageTitle>
        <div className="flex flex-wrap items-center gap-3">
          {search.group === 'unit' && (
            <div role="group" aria-label={t('units.viewLabel')} className="inline-flex overflow-hidden rounded border border-rule">
              {(['table', 'tree'] as const).map((mode) => {
                const active = (search.view ?? 'table') === mode;
                return (
                  <button
                    key={mode}
                    type="button"
                    aria-pressed={active}
                    onClick={() => void navigate({ to: '/applications', search: { group: 'unit', view: mode === 'tree' ? 'tree' : undefined }, replace: true })}
                    className={cn(
                      'cursor-pointer px-2.5 py-1 text-14 focus-visible:outline-offset-[-2px]',
                      active ? 'bg-chrome font-medium text-ink' : 'bg-surface text-ink-2 hover:bg-chrome hover:text-ink',
                      mode === 'tree' && 'border-s border-rule',
                    )}
                  >
                    {mode === 'table' ? t('units.viewTable') : t('units.viewTree')}
                  </button>
                );
              })}
            </div>
          )}
          <span className="flex items-center gap-2 whitespace-nowrap text-15">
            <span aria-hidden="true">{t('apps.groupBy')}</span>
            <Select
              label={t('apps.groupBy')}
              value={search.group ?? ''}
              onValueChange={(v) => void navigate({ to: '/applications', search: { group: (v || undefined) as ApplicationsSearch['group'], view: v === 'unit' ? search.view : undefined }, replace: true })}
              options={[
                { value: '', label: t('apps.groupNone') },
                ...(hasRepos || grouped ? [{ value: 'repository', label: t('apps.groupRepo') }] : []),
                { value: 'unit', label: t('apps.groupUnit') },
              ]}
            />
          </span>
        </div>
      </div>
      <div className="min-h-0 flex-1 overflow-auto">{body}</div>
      {hoveredApp && (
        <FloatingSummaryCard label={t('apps.summaryLabel')} onMouseEnter={keepAppOpen} onMouseLeave={scheduleHideApp}>
          <AppSummaryCard app={hoveredApp} maxOpen={maxOpen} />
        </FloatingSummaryCard>
      )}
    </div>
  );
}

function AppRow({ app, maxOpen, onOpen, onHover, onLeave }: { app: AppSummary; maxOpen: number; onOpen: () => void; onHover: () => void; onLeave: () => void }) {
  const { t } = useTranslation();
  const text = openText(app.open, t);
  const where = whereText(app, t);
  return (
    <Tr
      tabIndex={0}
      onClick={onOpen}
      onMouseEnter={onHover}
      onMouseLeave={onLeave}
      onFocus={onHover}
      onBlur={onLeave}
      onKeyDown={(e) => {
        if (e.key === 'Enter') onOpen();
      }}
      className="h-[53px] cursor-pointer align-middle focus-visible:outline-offset-[-2px]"
    >
      <Td className="py-0">
        <Link to="/applications/$id" params={{ id: app.id }} className="block truncate font-medium text-ink no-underline hover:underline" onClick={(e) => e.stopPropagation()}>
          {app.name}
        </Link>
        <span className="block truncate text-13 leading-4 text-ink-2" title={where || undefined}>
          {where ? `${where}. ` : ''}
          {t('apps.criticality', { level: app.business_criticality })}
          {app.internet_facing ? `, ${t('apps.internetFacing')}` : ''}
        </span>
      </Td>
      <Td className="py-0 @max-[800px]/list:hidden">
        <BandMixBar open={app.open} max={maxOpen} label={text || t('apps.noOpen')} />
        <span className={`mt-1 block truncate text-13 leading-4 ${text ? '' : 'text-ink-2'}`}>{text || t('apps.noOpen')}</span>
      </Td>
      <Td>
        {(() => {
          // The band is the server's: the worst band among the open findings (docs/51 step 3.1).
          const b = worstBand(app.open);
          return (
            <span className="flex items-center gap-2">
              {b ? <BandShape band={b} size={13} /> : <span aria-hidden="true" className="inline-block w-[13px]" />}
              <span className={`w-9 text-end text-16 font-semibold tnum ${b ? BAND_TEXT_CLASS[b] : 'text-ink-2'}`}>{app.risk_score}</span>
              <ScoreBar breakdown={null} score={app.risk_score} band={b} className="@max-[594px]/list:hidden" />
            </span>
          );
        })()}
      </Td>
      <Td align="end" className={cn('@max-[594px]/list:hidden', app.sla_breached > 0 ? 'font-semibold' : 'text-ink-2')}>{app.sla_breached}</Td>
      <Td align="end" className="text-ink-2" title={app.last_scan ? absoluteDate(app.last_scan) : undefined}>
        {app.last_scan ? shortAge(app.last_scan) : t('apps.never')}
      </Td>
    </Tr>
  );
}
