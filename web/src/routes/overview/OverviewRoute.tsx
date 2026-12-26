import { PageTitle } from '@/app/PageTitle';
import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { getOverview, getTenantCharts, listFindings, listTenantCoverage, qk, toProblem } from '@/api';
import type { LateGroup, Overview, TenantCoverageRow } from '@/api/types';
import { BandShape, CountBars, DeadlineBar, ProblemMessage, Skeleton } from '@/components';
import { PostureGauge, PostureOverTime, RiskCharts, TimeToFix } from '@/features/risk/RiskCharts';
import { openText } from '@/lib/apps';
import { toBand } from '@/lib/band';
import { absoluteDate, shortAge } from '@/lib/format';
import { quoteValue } from '@/lib/grammar';

const DAY = 86_400_000;
const OVERDUE_ROWS = 5;

/**
 * It opens with what changed and what is overdue (docs/13), not with a row of numbers. Beside it: the posture score. Below: the charts of the whole
 * tenant (D247), the applications ranked by risk, and those that were not scanned lately.
 */
export function OverviewRoute() {
  const { t } = useTranslation();
  useEffect(() => {
    document.title = `${t('overview.title')} - Rampart`;
  }, [t]);
  const ov = useQuery({ queryKey: qk.overview(), queryFn: ({ signal }) => getOverview(signal) }); // refreshed by the `findings` and `ingests` stream events
  const coverage = useQuery({ queryKey: qk.coverage.list(30), queryFn: ({ signal }) => listTenantCoverage(30, signal) });

  if (ov.isPending) {
    return (
      <div className="p-6" aria-busy="true" aria-label={t('common.loading')}>
        <Skeleton className="mb-3 h-5 w-72" />
        <Skeleton className="h-3 w-96" />
      </div>
    );
  }
  if (ov.isError) {
    return <div className="p-6"><ProblemMessage problem={toProblem(ov.error)} title={t('overview.loadFailed')} onRetry={() => void ov.refetch()} /></div>;
  }
  // Coverage that could not be read is said to be unavailable, never shown as "everything is covered".
  const cov: CoverageState = coverage.isPending ? 'loading' : coverage.isError ? (toProblem(coverage.error).status === 501 ? 'unavailable' : 'failed') : coverage.data.items;
  return <Body ov={ov.data} coverage={cov} />;
}

const MINE = 'owner:me state:open,under_investigation,affected';
const MINE_LATE = `${MINE} sla:breached`;

/** What the reader is the owner of. The server knows who `me` is; somebody without an e-mail address owns nothing. */
function Yours() {
  const { t } = useTranslation();
  const count = (q: string) => ({ queryKey: qk.findings.count(q), queryFn: async ({ signal }: { signal: AbortSignal }) => listFindings({ q, sort: '-score', limit: 1, signal }) });
  const open = useQuery(count(MINE));
  const total = open.data?.total ?? 0;
  const late = useQuery({ ...count(MINE_LATE), enabled: total > 0 });
  const lateTotal = late.data?.total ?? 0;
  const failed = open.error ?? late.error;
  const shown = (n: number, more?: boolean) => `${n.toLocaleString()}${more ? '+' : ''}`;
  return (
    <section className="mt-6" aria-labelledby="ov-yours" aria-busy={open.isPending}>
      <h2 id="ov-yours" className="mb-1 text-16 font-semibold">{t('overview.yours')}</h2>
      {failed ? (
        <ProblemMessage problem={toProblem(failed)} title={t('overview.yoursFailed')} onRetry={() => void (open.error ? open : late).refetch()} />
      ) : open.isPending || (total > 0 && late.isPending) ? (
        <Skeleton className="h-4 w-72" />
      ) : total === 0 ? (
        <p className="m-0 text-15 text-ink-2">{t('overview.yoursNone')}</p>
      ) : (
        <p className="m-0 text-15">
          {t('overview.yoursOpen', { count: total, shown: shown(total, open.data?.totalMore) })}{' '}
          <Link to="/findings" search={{ q: MINE }}>{t('overview.yoursSee')}</Link>
          <span className={lateTotal > 0 ? 'ms-4 font-semibold' : 'ms-4 text-ink-2'}>
            {lateTotal > 0 ? t('overview.yoursLate', { count: lateTotal, shown: shown(lateTotal, late.data?.totalMore) }) : t('overview.yoursOnTime')}
          </span>{' '}
          {lateTotal > 0 && <Link to="/findings" search={{ q: MINE_LATE }}>{t('overview.yoursSeeLate')}</Link>}
        </p>
      )}
    </section>
  );
}

type CoverageState = 'loading' | 'unavailable' | 'failed' | TenantCoverageRow[];

function Body({ ov, coverage }: { ov: Overview; coverage: CoverageState }) {
  const { t } = useTranslation();
  const open = openText(ov.open, t);
  const [now] = useState(() => Date.now()); // the clock the page was opened at
  const ch = ov.changes;
  const overdueShown = Math.min(OVERDUE_ROWS, ov.overdue.length);
  return (
    <div className="h-full overflow-y-auto">
      <div className="mx-auto max-w-[1234px] px-6 py-5">
        <PageTitle nav="overview">{t('overview.title')}</PageTitle>

        <div className="mt-5 grid grid-cols-[minmax(0,1fr)] gap-x-10 gap-y-6 tablet:grid-cols-[repeat(2,minmax(0,1fr))]">
        <section aria-labelledby="ov-changed">
          <h2 id="ov-changed" className="mb-1 text-16 font-semibold">{t('overview.changed')}</h2>
          <p className="m-0 text-18">{t('overview.changedLine', { new: ch.new, reopened: ch.reopened, fixed: ch.fixed })}</p>
          {ch.new > 0 && <Link to="/findings" search={{ q: 'age:<1d' }} className="mt-1 inline-block text-15">{t('overview.seeNew')}</Link>}
          <p className="m-0 mt-3 text-15 text-ink-2">{open ? t('overview.byBand', { parts: open }) : t('overview.nothingOpen')}</p>
        </section>
        <PostureGauge score={ov.posture_score} loss={ov.posture_loss} />
        </div>

        <Yours />

        <section className="mt-6" aria-labelledby="ov-overdue">
          <h2 id="ov-overdue" className="mb-1 text-16 font-semibold">{t('overview.overdue')}</h2>
          {ov.overdue.length === 0 ? (
            <p className="m-0 text-15 text-ink-2">{t('overview.overdueEmpty')}</p>
          ) : (
            <>
              {ov.overdue_total > overdueShown && (
                <p className="m-0 mb-1 text-14 text-ink-2">{t('overview.overdueMore', { count: ov.overdue_total, shown: overdueShown })} <Link to="/findings" search={{ q: 'sla:breached' }}>{t('overview.overdueAll')}</Link></p>
              )}
              <ol className="m-0 list-none border-t border-rule p-0 text-15">
                {ov.overdue.slice(0, OVERDUE_ROWS).map((f) => {
                  const fApp = f.app_slug || (f.app_name ? `"${f.app_name}"` : '');
                  const targetQ = f.vulnerability_id
                    ? `cve:${f.vulnerability_id}`
                    : (f.rule_id ? `rule:${f.rule_id}` : (fApp ? `app:${fApp}` : undefined));
                  return (
                    <li key={f.id} className="flex items-center gap-3 border-b border-rule py-2">
                      <BandShape band={toBand(f.band)} size={14} />
                      <Link
                        to="/findings"
                        search={{ q: targetQ, sel: f.id }}
                        className="min-w-0 flex-1 truncate font-medium text-ink no-underline hover:underline"
                      >
                        {f.title}
                      </Link>
                      <span className="hidden text-ink-2 sm:inline">{f.app_name}</span>
                      <span className="font-semibold">{t('overview.overdueBy', { days: Math.max(1, Math.floor((now - Date.parse(f.due)) / DAY)) })}</span>
                    </li>
                  );
                })}
              </ol>
            </>
          )}
        </section>

        <TenantRisk ov={ov} />

        <section className="mt-6" aria-labelledby="ov-apps">
          <h2 id="ov-apps" className="mb-1 text-16 font-semibold">{t('overview.apps')}</h2>
          {ov.top_apps.length === 0 ? (
            <p className="m-0 text-15 text-ink-2">{t('overview.appsEmpty')}</p>
          ) : (
            <ol className="m-0 list-none border-t border-rule p-0 text-15">
              {ov.top_apps.map((a) => (
                <li key={a.id} className="flex items-center gap-3 border-b border-rule py-2">
                  <span className="w-9 text-end text-16 font-semibold tnum">{a.risk_score}</span>
                  <Link to="/applications/$id" params={{ id: a.id }} className="min-w-0 flex-1 truncate font-medium text-ink no-underline hover:underline">{a.name}</Link>
                  <span className="text-ink-2">{openText(a.open, t)}</span>
                </li>
              ))}
            </ol>
          )}
        </section>

        <section className="mt-6" aria-labelledby="ov-gaps">
          <h2 id="ov-gaps" className="mb-1 text-16 font-semibold">{t('overview.gaps')}</h2>
          <p className="m-0 mb-1 text-14 text-ink-2">{t('overview.gapsHelp')}</p>
          {ov.coverage_gaps.length === 0 ? (
            <p className="m-0 text-15 text-ink-2">{t('overview.gapsEmpty')}</p>
          ) : (
            <ul className="m-0 list-none border-t border-rule p-0 text-15">
              {ov.coverage_gaps.map((a) => (
                <li key={a.id} className="flex items-center gap-3 border-b border-rule py-2">
                  <Link to="/applications/$id" params={{ id: a.id }} className="min-w-0 flex-1 truncate font-medium text-ink no-underline hover:underline">{a.name}</Link>
                  <span className="text-ink-2" title={a.last_scan ? absoluteDate(a.last_scan) : undefined}>{a.last_scan ? shortAge(a.last_scan) : t('apps.never')}</span>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="mt-6 pb-8" aria-labelledby="ov-coverage">
          <h2 id="ov-coverage" className="mb-1 text-16 font-semibold">{t('overview.coverageTitle')}</h2>
          {coverage === 'loading' ? (
            <Skeleton className="h-3 w-72" />
          ) : coverage === 'unavailable' || coverage === 'failed' ? (
            <p className="m-0 text-15 text-ink-2">{t(coverage === 'unavailable' ? 'overview.coverageUnavailable' : 'overview.coverageFailed')}</p>
          ) : coverage.length === 0 ? (
            <p className="m-0 text-15 text-ink-2">{t('overview.coverageNoApps')}</p>
          ) : coverage.every((c) => c.missing_categories.length === 0) ? (
            <p className="m-0 text-15 text-ink-2">{t('overview.coverageEmpty')}</p>
          ) : (
            <ul className="m-0 list-none border-t border-rule p-0 text-15">
              {coverage.filter((c) => c.missing_categories.length > 0).slice(0, 10).map((c) => (
                <li key={c.application_id} className="flex items-center justify-between gap-3 border-b border-rule py-1.5">
                  <div className="min-w-0 flex-1 truncate">
                    <Link to="/applications/$id" params={{ id: c.application_id }} className="font-medium text-ink no-underline hover:underline">{c.name}</Link>
                    {c.team && <span className="ms-2 text-14 text-ink-2">{c.team}</span>}
                    {c.team && c.team_source === 'backstage' && <span className="ms-1 text-14 text-ink-2">({t('overview.coverageTeamBackstage')})</span>}
                  </div>
                  <span className="font-mono text-14 text-ink-2">{t('overview.coverageMissing', { cats: c.missing_categories.join(', ') })}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}

/** The charts of the whole tenant: the same as an application's, and where the late findings are. */
function TenantRisk({ ov }: { ov: Overview }) {
  const { t } = useTranslation();
  const [days, setDays] = useState(90);
  const q = useQuery({ queryKey: qk.charts(days), queryFn: ({ signal }) => getTenantCharts(days, signal), retry: false });
  return (
    <RiskCharts query={q} days={days} onDays={setDays} scope="">
      <PostureOverTime days={days} />
      <section aria-labelledby="ov-deadlines">
        <h2 id="ov-deadlines" className="mb-1 text-16 font-semibold">{t('overview.deadlines')}</h2>
        <p className="m-0 mb-2 text-15">
          {ov.sla.adherence === undefined ? t('apps.noDeadlines') : t('apps.adherence', { percent: Math.round(ov.sla.adherence * 100) })}
        </p>
        <DeadlineBar within={ov.sla.within} late={ov.sla.late} breached={ov.sla.breached} />
      </section>
      {q.isSuccess && (
        <>
          <section aria-labelledby="ov-mttr">
            <h2 id="ov-mttr" className="mb-2 text-16 font-semibold">{t('charts.mttr')}</h2>
            <TimeToFix rows={q.data.mttr} />
          </section>
          <Late id="ov-late-apps" title={t('charts.lateApps')} rows={q.data.late_applications} />
          <Late id="ov-late-teams" title={t('charts.lateTeams')} rows={q.data.late_teams} />
        </>
      )}
    </RiskCharts>
  );
}

function Late({ id, title, rows }: { id: string; title: string; rows: LateGroup[] }) {
  const { t } = useTranslation();
  return (
    <section aria-labelledby={id}>
      <h2 id={id} className="mb-2 text-16 font-semibold">{title}</h2>
      {rows.length === 0 ? (
        <p className="m-0 text-15 text-ink-2">{t('charts.lateNone')}</p>
      ) : (
        <CountBars
          wide
          rows={rows.map((g) => ({
            key: g.id ?? g.name,
            label: g.slug ? <Link to="/findings" search={{ q: `app:${g.slug} sla:breached` }} title={g.name}>{g.name}</Link> : <Link to="/findings" search={{ q: `team:${g.name ? quoteValue(g.name) : 'none'} sla:breached` }} title={g.name}>{g.name || t('charts.noTeam')}</Link>,
            n: g.late,
            strong: true,
            note: t('charts.lateOf', { open: g.open }),
          }))}
        />
      )}
    </section>
  );
}
