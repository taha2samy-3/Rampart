import { PageTitle } from '@/app/PageTitle';
import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { listApplications, listReports, newReportHref, qk, reportHref, toProblem } from '@/api';
import type { KeptReport, ReportSchedule } from '@/api/types';
import { ProblemMessage, Select, Spinner, Table, TBody, Td, Th, THead, Tr } from '@/components';
import { absoluteDate, formatBytes, formatDateTime } from '@/lib/format';

const ALL = 'all'; // a choice has a value, so all of them is one
const PERIODS = [7, 30, 90, 180];

const EXAMPLE = `apiVersion: rampart.aspm.dev/v1alpha1
kind: ScheduledReport
metadata:
  name: monthly
spec:
  title: Monthly security report
  schedule: "0 7 1 * *"   # 07:00 UTC on the first of each month
  days: 30
  connectors: [ciso-mail]`;

/** The security report as a PDF (D241, D284): one about now, and those that are made at set times. A schedule is changed through its resource. */
export function ReportsRoute() {
  const { t } = useTranslation();
  useEffect(() => { document.title = `${t('nav.reports')} · Rampart`; }, [t]);
  const q = useQuery({ queryKey: qk.reports.list(), queryFn: ({ signal }) => listReports(signal) });
  return (
    <div className="flex h-full min-h-0 flex-col overflow-auto px-6 py-5">
      <header className="max-w-[80ch]">
        <PageTitle nav="reports">{t('nav.reports')}</PageTitle>
        <p className="mt-1 text-15 text-ink-2">{t('reports.subtitle')}</p>
      </header>
      <div className="mt-5 max-w-4xl space-y-8">
        <MakeOne />
        {q.isPending && <div className="flex h-24 items-center justify-center" aria-busy="true"><Spinner size={24} /></div>}
        {q.isError && <ProblemMessage problem={toProblem(q.error)} title={t('reports.loadFailed')} onRetry={() => void q.refetch()} />}
        {q.data && (
          <>
            <Schedules items={q.data.schedules} />
            <Kept items={q.data.items} />
          </>
        )}
      </div>
    </div>
  );
}

/** The name over a control. The control has it for a screen reader too, so this one is only for the eye. */
function Labelled({ text, children }: { text: string; children: React.ReactNode }) {
  return <div className="grid gap-1"><span aria-hidden="true" className="text-14 text-ink-2">{text}</span>{children}</div>;
}

function MakeOne() {
  const { t } = useTranslation();
  const [days, setDays] = useState(30);
  const [app, setApp] = useState('');
  const apps = useQuery({ queryKey: qk.applications.list(), queryFn: ({ signal }) => listApplications(signal) });
  return (
    <section aria-labelledby="rep-now">
      <h2 id="rep-now" className="text-18 font-semibold">{t('reports.now')}</h2>
      <div className="mt-2 flex flex-wrap items-end gap-3">
        <Labelled text={t('reports.application')}>
          <Select
            label={t('reports.application')}
            value={app || ALL}
            onValueChange={(v) => setApp(v === ALL ? '' : v)}
            options={[{ value: ALL, label: t('reports.everything') }, ...(apps.data ?? []).map((a) => ({ value: a.id, label: a.name }))]}
            className="w-[274px]"
          />
        </Labelled>
        <Labelled text={t('reports.period')}>
          <Select
            label={t('reports.period')}
            value={String(days)}
            onValueChange={(v) => setDays(Number(v))}
            options={PERIODS.map((n) => ({ value: String(n), label: t('reports.days', { count: n }) }))}
            className="w-[171px]"
          />
        </Labelled>
        <a
          href={newReportHref(days, app || undefined)}
          download
          className="inline-flex h-8 items-center rounded-ctl border border-accent bg-accent px-3 text-15 font-medium text-accent-contrast no-underline hover:brightness-110"
        >
          {t('reports.download')}
        </a>
      </div>
    </section>
  );
}

function Schedules({ items }: { items: ReportSchedule[] }) {
  const { t } = useTranslation();
  return (
    <section aria-labelledby="rep-scheduled">
      <h2 id="rep-scheduled" className="text-18 font-semibold">{t('reports.scheduled')}</h2>
      <p className="mt-1 max-w-[80ch] text-15 text-ink-2">{t('reports.scheduledBody')}</p>
      {items.length === 0 ? (
        <>
          <p className="mt-2 text-15">{t('reports.none')}</p>
          <pre tabIndex={0} className="mt-2 overflow-x-auto border border-rule bg-chrome p-3 font-mono text-14 leading-5">{EXAMPLE}</pre>
        </>
      ) : (
        <ul className="mt-2 divide-y divide-rule border-y border-rule text-15">
          {items.map((s) => (
            <li key={`${s.namespace}/${s.name}`} className="py-3">
              <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
                <span className="min-w-0 break-words">
                  <span className="font-medium">{s.title || s.name}</span>
                  <span className="ms-2 text-14 text-ink-2">{s.namespace}/{s.name}</span>
                </span>
                <span className="text-14 text-ink-2">
                  {s.suspended ? t('reports.suspended') : s.next ? t('reports.next', { when: formatDateTime(s.next) }) : t('reports.notInForce')}
                </span>
              </div>
              {s.schedule && (
                <p className="m-0 mt-1 text-ink-2">
                  {s.applications?.length ? t('reports.about_one', { days: s.days, names: s.applications.join(', ') }) : t('reports.about_all', { days: s.days })}
                  {'. '}{t('reports.sentWith', { names: s.connectors.join(', ') })}.{' '}
                  <code className="font-mono text-14">{s.schedule}</code>
                </p>
              )}
              {s.error && <p role="alert" className="mt-1 text-14 text-critical">{s.error}</p>}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Kept({ items }: { items: KeptReport[] }) {
  const { t } = useTranslation();
  return (
    <section aria-labelledby="rep-kept">
      <h2 id="rep-kept" className="text-18 font-semibold">{t('reports.kept')}</h2>
      <p className="mt-1 text-15 text-ink-2">{t(items.length ? 'reports.keptBody' : 'reports.keptEmpty')}</p>
      {items.length > 0 && (
        <div className="mt-2 overflow-x-auto">
          <Table stack aria-label={t('reports.kept')} className="min-w-[777px]">
            <colgroup><col /><col className="w-[240px]" /><col className="w-[194px]" /><col className="w-[126px]" /></colgroup>
            <THead>
              <tr>
                <Th>{t('reports.colReport')}</Th>
                <Th>{t('reports.colPeriod')}</Th>
                <Th>{t('reports.colMade')}</Th>
                <Th align="end">{t('reports.colFile')}</Th>
              </tr>
            </THead>
            <TBody>
              {items.map((r) => (
                <Tr key={r.id}>
                  <Td className="py-1.5">
                    <span className="block truncate" title={r.title}>{r.title}</span>
                    {r.size > 0 && <span className="block font-mono text-14 text-ink-2">{r.reference}</span>}
                    {r.error && <span className="block whitespace-normal break-words text-14 text-critical">{r.error}</span>}
                  </Td>
                  <Td>{t('reports.span', { from: absoluteDate(r.from), to: absoluteDate(r.to) })}</Td>
                  <Td><time dateTime={r.created_at}>{formatDateTime(r.created_at)}</time></Td>
                  <Td align="end">
                    {r.size > 0 ? (
                      <a href={reportHref(r.id)} download aria-label={t('reports.downloadOf', { title: r.title, day: absoluteDate(r.to) })}>PDF, {formatBytes(r.size)}</a>
                    ) : (
                      <span className="text-ink-2">{t('reports.notMade')}</span>
                    )}
                  </Td>
                </Tr>
              ))}
            </TBody>
          </Table>
        </div>
      )}
    </section>
  );
}
