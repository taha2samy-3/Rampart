import { useEffect } from 'react';
import { Link, useNavigate } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { PageTitle } from '@/app/PageTitle';
import { useAccess } from '@/app/useAccess';
import { ProblemMessage, Spinner, Table, Tabs, TabsContent, TabsList, TabsTrigger, TBody, Td, Th, THead, Tr } from '@/components';
import { IconCheck, IconHistory, IconJobs, IconWarning } from '@/components/icons';
import { toProblem } from '@/api';
import { AskButton } from '@/features/jobs/AskButton';
import { JobResult } from '@/features/jobs/JobResult';
import { FREQUENT_S, jobTitle, sum, useJobs, type Job, type JobLane, type JobsResponse, type ScheduledTask } from '@/features/jobs/jobs';
import { absoluteDateTime, sinceShort, tookShort, untilShort } from '@/lib/format';
import { useNow } from '@/lib/useNow';
import { cn } from '@/lib/cn';

/** What works in the background: the queue, with what runs, waits and ended, and what runs on a schedule. */
export function JobsRoute({ tab }: { tab?: 'schedule' }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const q = useJobs(true);
  const now = useNow(10_000);
  useEffect(() => { document.title = `${t('nav.jobs')} · Rampart`; }, [t]);
  return (
    <div className="px-6 py-5 max-sm:px-3">
      <PageTitle nav="jobs">{t('nav.jobs')}</PageTitle>
      <p className="mt-1.5 max-w-[80ch] text-15 text-ink-2">{t('jobs.subtitle')}</p>
      {q.isPending ? <div className="py-10"><Spinner /></div> : q.isError ? <ProblemMessage problem={toProblem(q.error)} /> : (
        <Tabs value={tab ?? 'queue'} onValueChange={(v) => void navigate({ to: '/jobs', search: { tab: v === 'schedule' ? v : undefined }, replace: true })} className="mt-3">
          <TabsList label={t('nav.jobs')}>
            <TabsTrigger value="queue" icon={IconJobs}>{t('jobs.tabQueue')}</TabsTrigger>
            <TabsTrigger value="schedule" icon={IconHistory}>{t('jobs.tabSchedule')}</TabsTrigger>
          </TabsList>
          <TabsContent value="queue"><Queue data={q.data} now={now} /></TabsContent>
          <TabsContent value="schedule"><Schedule items={q.data.schedule} now={now} /></TabsContent>
        </Tabs>
      )}
    </div>
  );
}

function Queue({ data, now }: { data: JobsResponse; now: number }) {
  const { t } = useTranslation();
  const { can } = useAccess();
  const mayRetry = can(undefined, 'integrations.manage');
  return (
    <>
      <div className="mt-5 flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
        <p role="status" className="m-0 text-18 font-semibold">{t('jobs.state', { running: sum(data, 'running'), waiting: sum(data, 'waiting') + sum(data, 'retrying') })}</p>
        <p className="m-0 flex items-center gap-4 text-14 text-ink-2" aria-hidden="true">
          <span className="flex items-center gap-1.5"><Block kind="running" />{t('jobs.running')}</span>
          <span className="flex items-center gap-1.5"><Block kind="waiting" />{t('jobs.waiting')}</span>
          <span className="flex items-center gap-1.5"><Block kind="retry" />{t('jobs.retrying')}</span>
        </p>
      </div>
      <ul className="m-0 mt-2 list-none border-t border-rule p-0">
        {data.lanes.map((x) => <Lane key={x.kind} of={x} now={now} />)}
      </ul>

      <h2 className="mt-7 text-16">{t('jobs.latest')}</h2>
      <Table stack aria-label={t('jobs.latest')} className="mt-1 min-w-[44rem] max-sm:min-w-0">
        <THead>
          <tr>
            <Th className="w-[36%]">{t('jobs.colJob')}</Th>
            <Th className="w-[18%]">{t('jobs.colKind')}</Th>
            <Th className="w-[26%]">{t('jobs.colResult')}</Th>
            <Th align="end" className="w-[9%]">{t('jobs.colTook')}</Th>
            <Th align="end" className="w-[11%]">{t('jobs.colEnded')}</Th>
          </tr>
        </THead>
        <TBody>
          {data.recent.length === 0 && <Tr><Td colSpan={5} className="py-3 text-ink-2">{t('jobs.noneEnded')}</Td></Tr>}
          {data.recent.map((j) => (
            <Tr key={j.id}>
              <Td className="py-1.5 align-top whitespace-normal">
                <JobName job={j} />
                {j.error && <span className="block text-14 text-ink-2">{j.error}</span>}
                {j.reason && <span className="block text-14 text-ink-2">{t(`jobs.sendReason.${j.reason}`, { defaultValue: t('jobs.sendReason.other') })}</span>}
              </Td>
              <Td className="py-1.5 align-top text-ink-2">{t(`jobs.kind.${j.kind}`)}</Td>
              <Td className="py-1.5 align-top">
                <JobResult job={j} />
                {j.can_retry && mayRetry && <div className="mt-1"><AskButton path={`/api/v1/jobs/${j.id}/retry`} label={t('jobs.tryAgain')} about={jobTitle(t, j)} /></div>}
              </Td>
              <Td align="end" className="py-1.5 align-top">{j.duration_ms !== undefined ? tookShort(j.duration_ms) : ''}</Td>
              <Td align="end" className="py-1.5 align-top text-ink-2"><time dateTime={j.at} title={absoluteDateTime(j.at)}>{sinceShort(j.at, now)}</time></Td>
            </Tr>
          ))}
        </TBody>
      </Table>
    </>
  );
}

/** The name of a job, as a link to what it made: the run of a report, the application of an analysis. */
function JobName({ job }: { job: Job }) {
  const { t } = useTranslation();
  const name = jobTitle(t, job);
  if (job.run_id) return <Link to="/ingestion" search={{ sel: job.run_id }} className="font-medium text-accent hover:underline">{name}</Link>;
  if (job.application_id) return <Link to="/applications/$id" params={{ id: job.application_id }} className="font-medium text-accent hover:underline">{name}</Link>;
  return <span className="font-medium">{name}</span>;
}

const SHOWN = 24;

/** One kind of work as it stands in line: what runs first, then what waits. */
function Lane({ of, now }: { of: JobLane; now: number }) {
  const { t } = useTranslation();
  const total = of.running + of.retrying + of.waiting;
  const shown: Array<'running' | 'retry' | 'waiting'> = [];
  for (let i = 0; i < of.running && shown.length < SHOWN; i++) shown.push('running');
  for (let i = 0; i < of.retrying && shown.length < SHOWN; i++) shown.push('retry');
  for (let i = 0; i < of.waiting && shown.length < SHOWN; i++) shown.push('waiting');
  const more = Math.max(0, total - shown.length);
  return (
    <li className="grid grid-cols-[12rem_minmax(0,1fr)_minmax(0,18rem)] items-center gap-x-6 gap-y-1 border-b border-rule py-3 max-lg:grid-cols-1">
      <div>
        <div className="font-medium">{t(`jobs.kind.${of.kind}`)}</div>
        <div className="text-14 text-ink-2">{total === 0 ? t('jobs.laneEmpty') : t('jobs.lane', { running: of.running, waiting: of.waiting + of.retrying })}</div>
      </div>
      <div aria-hidden="true" className="flex flex-wrap items-center gap-1">
        {shown.map((k, i) => <Block key={i} kind={k} large />)}
        {more > 0 && <span className="ps-1 text-14 text-ink-2">{t('jobs.more', { count: more })}</span>}
        {total === 0 && <span className="h-px w-full bg-rule" />}
      </div>
      {of.last && (
        <div className="min-w-0 text-14">
          <div className="text-ink-2">{t('jobs.laneLast', { when: sinceShort(of.last.at, now) })}</div>
          <div className="truncate" title={jobTitle(t, of.last)}>{jobTitle(t, of.last)}</div>
        </div>
      )}
    </li>
  );
}

function Block({ kind, large }: { kind: 'running' | 'waiting' | 'retry'; large?: boolean }) {
  return <span className={cn('inline-block shrink-0 border-[1.5px]', large ? 'h-6 w-4' : 'h-3.5 w-2.5', kind === 'running' ? 'border-accent bg-accent' : kind === 'retry' ? 'border-high' : 'border-ink-2/60')} />;
}

const HOURS = 6;

function Schedule({ items, now }: { items: ScheduledTask[]; now: number }) {
  const { t } = useTranslation();
  const { can } = useAccess();
  const mayRun = can(undefined, 'feeds.sync'); // a run works for every tenant
  const failed = items.filter((s) => s.last_ok === false).length;
  const late = items.filter((s) => s.state === 'late').length;
  if (items.length === 0) return <p role="status" className="m-0 mt-5 text-ink-2">{t('jobs.noSchedule')}</p>;
  return (
    <>
      <p role="status" className="m-0 mt-5 text-18 font-semibold">{[
        failed > 0 && t('jobs.scheduleFailed', { count: failed, total: items.length }),
        late > 0 && t('jobs.scheduleLate', { count: late, total: items.length }),
      ].filter(Boolean).join('. ') || t('jobs.scheduleOk', { total: items.length })}</p>
      <Table stack aria-label={t('jobs.tabSchedule')} className="mt-2 min-w-[60rem] max-sm:min-w-0">
        <THead>
          <tr>
            <Th className="w-[27%]">{t('jobs.colTask')}</Th>
            <Th className="w-[17%]">{t('jobs.colLast')}</Th>
            <Th className="w-[41%]">
              <span className="sr-only">{t('jobs.colTime')}</span>
              <span aria-hidden="true" className="grid grid-cols-3"><span>{t('jobs.hoursAgo', { n: HOURS })}</span><span className="text-center font-semibold text-ink">{t('jobs.now')}</span><span className="text-end">{t('jobs.inHours', { n: HOURS })}</span></span>
            </Th>
            <Th align="end" className="w-[15%]">{t('jobs.colNext')}</Th>
          </tr>
        </THead>
        <TBody>
          {items.map((s) => (
            <Tr key={s.id}>
              <Td className="py-2 whitespace-normal">
                <span className="font-medium">{t(`jobs.schedule.${s.id}`)}</span>
                <span className="block text-14 text-ink-2">{t('jobs.every', { every: tookShort(s.every_seconds * 1000) })}</span>
              </Td>
              <Td className="py-2 whitespace-normal">
                <LastRun of={s} now={now} />
              </Td>
              <Td className="px-3 max-sm:hidden!"><Line of={s} now={now} /></Td>
              <Td align="end" className="py-2">
                {s.requested_at ? t('jobs.requested') : s.state === 'late' ? t('jobs.overdue') : untilShort(s.next_at, now)}
                {s.can_run && mayRun && <div className="mt-1"><AskButton path={`/api/v1/schedule/${s.id}/run`} label={t('jobs.runNow')} about={t(`jobs.schedule.${s.id}`)} /></div>}
              </Td>
            </Tr>
          ))}
        </TBody>
      </Table>
    </>
  );
}

function LastRun({ of, now }: { of: ScheduledTask; now: number }) {
  const { t } = useTranslation();
  const bad = of.last_ok === false;
  const Mark = bad ? IconWarning : IconCheck;
  const detail = bad ? t(`jobs.reason.${of.reason === 'database' ? 'database' : 'other'}`) : of.duration_ms !== undefined ? t('jobs.took', { took: tookShort(of.duration_ms) }) : '';
  return (
    <>
      {of.state === 'running' ? <span className="flex items-center gap-1.5"><Spinner size={14} />{t('jobs.runsNow')}</span> : of.last_at ? (
        <span className="flex items-center gap-1.5">
          <Mark width={16} height={16} className={cn('shrink-0', bad ? 'text-critical' : 'text-resolved')} />
          {bad ? t('jobs.failedWhen', { when: sinceShort(of.last_at, now) }) : sinceShort(of.last_at, now)}
        </span>
      ) : <span className="text-ink-2">{t('jobs.neverRan')}</span>}
      <span className="block text-14 text-ink-2">{detail}</span>
      {of.state === 'late' && <span className="block text-14 font-medium text-critical">{t('jobs.late', { when: sinceShort(of.next_at, now) })}</span>}
    </>
  );
}

/** The runs of the last hours on the left of now, and the ones that are due on its right. A task that runs all the time is a band. */
function Line({ of, now }: { of: ScheduledTask; now: number }) {
  const span = HOURS * 3_600_000;
  const x = (t: number) => 50 + ((t - now) / span) * 50;
  const past = of.runs.map((r) => ({ x: x(Date.parse(r.at)), ok: r.ok })).filter((r) => r.x >= 0 && r.x <= 50);
  const due: number[] = [];
  const from = Math.max(0, x(Date.parse(of.steady_since ?? of.last_at ?? '') || now));
  const until = of.state === 'late' ? Math.max(from, x(Date.parse(of.last_at ?? '') || now)) : 50;
  if (of.next_at && of.every_seconds > FREQUENT_S && of.state !== 'late') for (let at = Date.parse(of.next_at); at < now + span; at += of.every_seconds * 1000) due.push(x(at));
  return (
    <svg aria-hidden="true" width="100%" height="36" className="block overflow-visible">
      <line x1="0" x2="100%" y1="18" y2="18" className="stroke-rule" />
      {of.every_seconds <= FREQUENT_S ? (
        <>
          <rect x={`${from}%`} y="14" width={`${until - from}%`} height="8" className="fill-resolved" />
          {of.state !== 'late' && <rect x="50%" y="14" width="50%" height="8" className="fill-surface stroke-ink-2/60" />}
        </>
      ) : due.map((d, i) => <rect key={i} x={`${d}%`} y="11.5" width="4" height="13" transform="translate(-2 0)" className="fill-surface stroke-ink-2/60" />)}
      {past.map((r, i) => <rect key={i} x={`${r.x}%`} y={r.ok ? 11 : 7} width="4" height={r.ok ? 14 : 22} transform="translate(-2 0)" className={r.ok ? 'fill-resolved' : 'fill-critical'} />)}
      <line x1="50%" x2="50%" y1="-8" y2="44" className="stroke-ink" strokeWidth="1.5" />
    </svg>
  );
}
