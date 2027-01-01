import { useQuery, type UseQueryResult } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { listSnapshots, qk, toProblem } from '@/api';
import type { AgeBuckets, DueBuckets, MeanTimeToFix, PostureLoss, RiskHistory } from '@/api/types';
import { absoluteDate } from '@/lib/format';
import { BandBars, BandTrendPanels, CountBars, CountTrendPanels, Gauge, ProblemMessage, Select, Skeleton, VelocityBars, toWeeks } from '@/components';

const PERIODS = [30, 90, 180];

/**
 * The charts of a tenant or of one application (D93, D247): what is open by band, what arrived against what was fixed,
 * how long the open ones have waited and when they are due. scope is put before the filter of a link to the findings.
 * The children stand in the same grid as the small charts.
 */
export function RiskCharts({
  query: q,
  days,
  onDays,
  scope,
  children,
}: {
  query: UseQueryResult<RiskHistory>;
  days: number;
  onDays: (days: number) => void;
  scope: string;
  children?: React.ReactNode;
}) {
  const { t } = useTranslation();
  const empty = q.isSuccess && q.data.points.every((p) => p.critical + p.high + p.medium + p.low + p.new + p.fixed === 0);
  return (
    <>
      <section className="mt-6" aria-labelledby="charts-trend">
        <div className="mb-2 flex items-baseline gap-3">
          <h2 id="charts-trend" className="text-16 font-semibold">{t('charts.trend')}</h2>
          <Select
            label={t('charts.period')}
            className="ms-auto"
            value={String(days)}
            onValueChange={(v) => onDays(Number(v))}
            options={PERIODS.map((n) => ({ value: String(n), label: t('charts.lastDays', { days: n }) }))}
          />
        </div>
        {q.isPending ? (
          <Skeleton className="h-40 w-full" />
        ) : q.isError ? (
          <ProblemMessage problem={toProblem(q.error)} title={t('charts.failed')} onRetry={() => void q.refetch()} />
        ) : empty ? (
          <p className="m-0 text-15 text-ink-2">{t('charts.nothing')}</p>
        ) : (
          <>
            <BandTrendPanels points={q.data.points} days={q.data.days} />
            <p className="m-0 mt-1 text-14 text-ink-2">{t('charts.trendNote')}</p>
          </>
        )}
      </section>
      <div className="mt-6 grid grid-cols-[minmax(0,1fr)] gap-x-10 gap-y-6 tablet:grid-cols-[repeat(2,minmax(0,1fr))]">
        {q.isSuccess && !empty && (
          <>
            <section aria-labelledby="charts-velocity">
              <h2 id="charts-velocity" className="mb-1 text-16 font-semibold">{t('charts.velocity')}</h2>
              <VelocityBars weeks={toWeeks(q.data.points)} />
            </section>
            <section aria-labelledby="charts-due">
              <h2 id="charts-due" className="mb-2 text-16 font-semibold">{t('charts.due')}</h2>
              <Due due={q.data.due} scope={scope} />
            </section>
            <section aria-labelledby="charts-age">
              <h2 id="charts-age" className="mb-2 text-16 font-semibold">{t('charts.age')}</h2>
              <Ages aging={q.data.aging} />
            </section>
          </>
        )}
        {children}
      </div>
    </>
  );
}

/** Past 90 days is set darker: those are the backlog, not the flow. */
function Ages({ aging }: { aging: AgeBuckets }) {
  const { t } = useTranslation();
  return (
    <CountBars
      rows={[
        { key: 'under_30', label: t('charts.ageUnder30'), n: aging.under_30 },
        { key: 'd30_90', label: t('charts.age90'), n: aging.d30_90 },
        { key: 'd90_180', label: t('charts.age180'), n: aging.d90_180, strong: true },
        { key: 'over_180', label: t('charts.ageOver180'), n: aging.over_180, strong: true },
      ]}
    />
  );
}

/** What is late or due within the week is darker and leads to its findings: the filter counts the same ones. */
function Due({ due, scope }: { due: DueBuckets; scope: string }) {
  const { t } = useTranslation();
  const link = (text: string, filter: string, n: number) => (n > 0 ? <Link to="/findings" search={{ q: scope + filter }}>{text}</Link> : text);
  return (
    <CountBars
      rows={[
        { key: 'overdue', label: link(t('charts.dueOverdue'), 'sla:breached', due.overdue), n: due.overdue, strong: true },
        { key: 'week', label: link(t('charts.dueWeek'), 'sla:due:7d', due.in_7_days), n: due.in_7_days, strong: true },
        { key: 'month', label: t('charts.dueMonth'), n: due.in_30_days },
        { key: 'later', label: t('charts.dueLater'), n: due.later },
        ...(due.paused > 0 ? [{ key: 'paused', label: t('charts.duePaused'), n: due.paused }] : []),
        ...(due.none > 0 ? [{ key: 'none', label: t('charts.dueNone'), n: due.none }] : []),
      ]}
    />
  );
}

/** One bar per band that had a fix in the last 90 days. */
export function TimeToFix({ rows }: { rows: MeanTimeToFix[] }) {
  const { t } = useTranslation();
  if (rows.length === 0) return <p className="m-0 text-15 text-ink-2">{t('charts.mttrEmpty')}</p>;
  return (
    <BandBars
      rows={rows.map((m) => ({ band: m.band, value: m.days }))}
      unit={t('charts.mttrUnit')}
      describe={(r) => {
        const m = rows.find((x) => x.band === r.band)!;
        return t('charts.mttrRow', { days: m.days.toFixed(1), fixed: m.fixed });
      }}
    />
  );
}

/**
 * The posture score as a half circle of 1000 points: what is left, and what took the rest. The change is against the
 * oldest daily count of the last 30 days; without one there is no change to speak of.
 */
export function PostureGauge({ appId, score, loss }: { appId?: string; score: number; loss: PostureLoss }) {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.snapshots.list(appId, 30), queryFn: ({ signal }) => listSnapshots(appId, 30, signal), retry: false });
  const today = new Date().toISOString().slice(0, 10);
  const before = q.data?.items.filter((s) => s.snapshot_date < today).at(-1);
  const by = before ? score - before.posture_score : 0;
  return (
    <section aria-labelledby="posture">
      <h2 id="posture" className="mb-2 text-16 font-semibold">{t('charts.posture')}</h2>
      <Gauge
        value={score}
        max={1000}
        of={t('charts.postureOf')}
        label={t('charts.postureLabel', { score })}
        parts={[
          { key: 'left', label: t('charts.postureLeft'), n: score, color: 'var(--resolved)' },
          { key: 'open', label: t('charts.lossOpen'), n: loss.open_findings, color: 'var(--ink)' },
          { key: 'deadlines', label: t('charts.lossDeadlines'), n: loss.deadlines, color: 'var(--ink-2)' },
          { key: 'scans', label: t('charts.lossScans'), n: loss.not_scanned, color: 'color-mix(in srgb, var(--ink-2) 45%, transparent)' },
        ].filter((p) => !(appId && p.key !== 'left' && p.key !== 'open'))}
      />
      <p className="m-0 mt-2 text-14 text-ink-2">
        {t('charts.postureHelp')}{' '}
        {before && t(by === 0 ? 'charts.postureSame' : by > 0 ? 'charts.postureUp' : 'charts.postureDown', { by: Math.abs(by), day: absoluteDate(`${before.snapshot_date}T12:00:00Z`) })}
      </p>
      {q.isError && (
        <ProblemMessage
          className="mt-2"
          problem={toProblem(q.error)}
          title="Posture change comparison unavailable"
          onRetry={() => void q.refetch()}
        />
      )}
    </section>
  );
}

/** The posture score of the tenant or of one application, from the counts of each day. */
export function PostureOverTime({ appId, days }: { appId?: string; days: number }) {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.snapshots.list(appId, days), queryFn: ({ signal }) => listSnapshots(appId, days, signal), retry: false });
  const rows = q.isSuccess ? [...q.data.items].reverse() : [];
  return (
    <section aria-labelledby="charts-score">
      <h2 id="charts-score" className="mb-1 text-16 font-semibold">{t('charts.score')}</h2>
      {q.isPending ? (
        <Skeleton className="h-24 w-full" />
      ) : q.isError ? (
        <ProblemMessage problem={toProblem(q.error)} title={t('charts.scoreFailed')} onRetry={() => void q.refetch()} />
      ) : rows.length === 0 ? (
        <p className="m-0 text-15 text-ink-2">{t('charts.scoreEmpty')}</p>
      ) : (
        <>
          <p className="m-0 mb-1 text-14 text-ink-2">{t('charts.scoreHelp')}</p>
          <CountTrendPanels label={t('charts.score')} days={rows.map((r) => r.snapshot_date)} series={[{ key: 'score', label: t('charts.scoreSeries'), values: rows.map((r) => r.posture_score) }]} />
        </>
      )}
    </section>
  );
}
