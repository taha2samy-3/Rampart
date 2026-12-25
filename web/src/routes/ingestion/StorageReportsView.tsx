import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { listReportIngests, qk, toProblem } from '@/api';
import type { ReportIngestItem } from '@/api/types';
import { CommandLine, EmptyState, ProblemMessage, Spinner, Table, TBody, Td, Th, THead, Tr } from '@/components';
import { cn } from '@/lib/cn';
import { absoluteDateTime } from '@/lib/format';

const HIDE_NARROW = '@max-[731px]/list:hidden';

/** Reasons whose words say all there is; with any other the server's own message is shown too. */
const CLEAR = new Set(['ObjectNotFound', 'QuotaExceeded', 'UnknownParser', 'ParserUnavailable', 'ApplicationNotFound', 'ObjectStorageNotConfigured', 'SHA256Mismatch']);

/** The reports the tenant asked for from object storage (ReportIngest, D177): the run each became, or why it has none. */
export function StorageReportsView({ onOpenRun }: { onOpenRun: () => void }) {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.runs.fromStorage(), queryFn: ({ signal }) => listReportIngests(signal) });
  if (q.isPending) {
    return <div className="flex h-40 items-center justify-center" aria-busy="true" aria-label={t('common.loading')}><Spinner size={24} /></div>;
  }
  if (q.isError) {
    return <ProblemMessage problem={toProblem(q.error)} title={t('storageReports.loadFailed')} onRetry={() => void q.refetch()} className="m-4" />;
  }
  if (q.data.length === 0) {
    return <EmptyState className="mt-6" title={t('storageReports.empty')}>{t('storageReports.emptyBody')}</EmptyState>;
  }
  const stuck = q.data.find((r) => r.state === 'refused' || r.state === 'waiting');
  return (
    <div className="min-h-0 flex-1 overflow-auto px-4 py-4">
      <p className="m-0 max-w-[72ch] text-15 text-ink-2">{t('storageReports.intro')}</p>
      <div className="@container/list mt-4">
        <Table aria-label={t('storageReports.table')}>
          <colgroup><col className="w-1/2" /><col /><col className={cn('w-[214px]', HIDE_NARROW)} /></colgroup>
          <THead>
            <Tr>
              <Th>{t('storageReports.report')}</Th>
              <Th>{t('storageReports.state')}</Th>
              <Th className={HIDE_NARROW}>{t('storageReports.updated')}</Th>
            </Tr>
          </THead>
          <TBody>
            {q.data.map((r) => (
              <Tr key={`${r.namespace ?? ''}/${r.name}`}>
                <Td className="whitespace-normal py-2">
                  <span className="block font-medium">{r.name}</span>
                  {r.object_key && <span className="block break-all font-mono text-13 text-ink-2">{r.object_key}</span>}
                  {r.application && <span className="block text-14 text-ink-2 [overflow-wrap:anywhere]">{t('storageReports.forApplication', { application: r.application, parser: r.parser })}</span>}
                </Td>
                <Td className="whitespace-normal py-2"><State item={r} onOpenRun={onOpenRun} /></Td>
                <Td className={cn('whitespace-nowrap font-mono text-14 text-ink-2', HIDE_NARROW)}>{absoluteDateTime(r.updated_at)}</Td>
              </Tr>
            ))}
          </TBody>
        </Table>
      </div>
      {stuck && (
        <div className="mt-3 flex min-w-0 flex-wrap items-center gap-2 text-14 text-ink-2 [&>*]:max-w-full">
          <span>{t('storageReports.details')}</span>
          <CommandLine command={`kubectl describe reportingest ${stuck.name}${stuck.namespace ? ` -n ${stuck.namespace}` : ''}`} />
        </div>
      )}
    </div>
  );
}

function State({ item: r, onOpenRun }: { item: ReportIngestItem; onOpenRun: () => void }) {
  const { t } = useTranslation();
  if (r.state === 'started') {
    if (!r.run_id || !r.run_status) return <>{t('storageReports.runRemoved')}</>;
    return (
      <>
        <span className={r.run_status === 'failed' ? 'font-semibold' : undefined}>{t(`ingestion.status.${r.run_status}`)}</span>{' '}
        <Link to="/ingestion" search={{ sel: r.run_id }} onClick={onOpenRun} className="text-accent underline" aria-label={t('storageReports.openRunOf', { name: r.name })}>
          {t('storageReports.openRun')}
        </Link>
      </>
    );
  }
  if (r.state === 'pending') return <>{t('storageReports.pending')}</>;
  const reason = r.reason ?? '';
  return (
    <>
      <span className="block font-semibold">{t([`storageReports.reasons.${reason}`, 'storageReports.reasons.default'])}</span>
      {r.message && !CLEAR.has(reason) && <span className="block break-words text-14">{r.message}</span>}
      <span className="block text-14 text-ink-2">{t(r.state === 'refused' ? 'storageReports.refused' : 'storageReports.waiting')}</span>
    </>
  );
}
