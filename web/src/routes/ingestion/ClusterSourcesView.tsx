import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { listClusterSources, qk, toProblem } from '@/api';
import type { ClusterSourceItem } from '@/api/types';
import { CommandLine, EmptyState, ProblemMessage, Spinner, Table, TBody, Td, Th, THead, Tr } from '@/components';
import { absoluteDateTime } from '@/lib/format';

/** A Go duration such as 5m0s or 1h0m0s, without its zeros. */
function interval(d: string): string {
  return d.replace(/^0h/, '').replace(/(h)0m0s$|(m)0s$/, '$1$2');
}

/** The reports that are read in Kubernetes (ClusterScanSource, D236), with what each gave this tenant. */
export function ClusterSourcesView() {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.clusterSources.list(), queryFn: ({ signal }) => listClusterSources(signal) });
  if (q.isPending) {
    return <div className="flex h-40 items-center justify-center" aria-busy="true" aria-label={t('common.loading')}><Spinner size={24} /></div>;
  }
  if (q.isError) {
    return <ProblemMessage problem={toProblem(q.error)} title={t('clusterSources.loadFailed')} onRetry={() => void q.refetch()} className="m-4" />;
  }
  if (q.data.items.length === 0) {
    return <EmptyState className="mt-6" title={t('clusterSources.empty')}>{t('clusterSources.emptyBody')}</EmptyState>;
  }
  return (
    <div className="min-h-0 flex-1 overflow-auto px-4 py-4">
      <p className="m-0 max-w-[72ch] text-15 text-ink-2">{t('clusterSources.intro')}</p>
      {q.data.items.map((s) => <Source key={s.name} source={s} />)}
    </div>
  );
}

function Source({ source: s }: { source: ClusterSourceItem }) {
  const { t } = useTranslation();
  const why = (reason: string) => t([`clusterSources.reasons.${reason}`, 'clusterSources.reasons.default'], { reason });
  const failing = Boolean(s.reason) || Boolean(s.running_reason) || s.resources.some((r) => r.reason);
  return (
    <section aria-labelledby={`cluster-source-${s.name}`} className="mt-6">
      <h2 id={`cluster-source-${s.name}`} className="m-0 text-16 font-semibold">{s.name}</h2>
      {s.cluster && (
        <p className="m-0 mt-0.5 text-14 text-ink-2">
          {t('clusterSources.every', { cluster: s.cluster, interval: interval(s.interval) })}
          {s.checked_at && <>. {t('clusterSources.checked', { when: absoluteDateTime(s.checked_at) })}</>}
        </p>
      )}
      {s.reason && <p className="m-0 mt-2 text-15 font-semibold">{why(s.reason)}</p>}
      {s.resources.length > 0 && (
        <div className="mt-2 overflow-x-auto">
          <Table stack aria-label={s.name} className="min-w-[1143px]">
            <colgroup><col className="w-[400px]" /><col className="w-[137px]" /><col className="w-[103px]" /><col className="w-[80px]" /><col className="w-[206px]" /><col /></colgroup>
            <THead>
              <Tr>
                <Th>{t('clusterSources.resource')}</Th>
                <Th>{t('clusterSources.parser')}</Th>
                <Th align="end">{t('clusterSources.workloads')}</Th>
                <Th align="end">{t('clusterSources.reports')}</Th>
                <Th>{t('clusterSources.readAt')}</Th>
                <Th>{t('clusterSources.state')}</Th>
              </Tr>
            </THead>
            <TBody>
              {s.resources.map((r) => (
                <Tr key={r.resource}>
                  <Td className="font-mono text-14">{r.resource}</Td>
                  <Td>{r.parser}</Td>
                  <Td align="end" className="tabular-nums">{r.workloads}</Td>
                  <Td align="end" className="tabular-nums">{r.reports}</Td>
                  <Td className="whitespace-nowrap font-mono text-14 text-ink-2">{r.read_at ? absoluteDateTime(r.read_at) : ''}</Td>
                  <Td className="whitespace-normal py-1">{r.reason ? <span className="font-semibold">{why(r.reason)}</span> : s.reason ? '' : t('clusterSources.reading')}</Td>
                </Tr>
              ))}
            </TBody>
          </Table>
        </div>
      )}
      {s.running_images && !s.reason && (
        <p className="m-0 mt-2 text-15">
          {s.running_reason ? <span className="font-semibold">{t('clusterSources.podsNotRead')} {why(s.running_reason)}</span> : t('clusterSources.podsRead')}
        </p>
      )}
      {failing && (
        <div className="mt-2 flex flex-wrap items-center gap-2 text-14 text-ink-2">
          <span>{t('clusterSources.details')}</span>
          <CommandLine command={`kubectl describe clusterscansource ${s.name}`} />
        </div>
      )}
    </section>
  );
}
