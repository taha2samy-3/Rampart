import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { getRetention, qk, toProblem } from '@/api';
import type { TenantRetention } from '@/api/types';
import { ProblemMessage, Skeleton, Table, TBody, Td, Th, THead, Tr } from '@/components';

/** How long the data of the tenant is kept, and whose word each period is (docs/16 D244). They are set in files, so nothing is edited here. */
export function RetentionSection() {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.retention(), queryFn: ({ signal }) => getRetention(signal), retry: false });
  const kept = (p: TenantRetention['periods'][number]) => {
    if (p.name === 'sboms.keepPerTrack') return p.value === 0 ? t('retention.anyNumber') : t('retention.newest', { count: p.value });
    return p.value === 0 ? t('retention.forever') : t('retention.days', { count: p.value });
  };
  return (
    <section className="mt-8" aria-labelledby="retention-h">
      <h2 id="retention-h" className="text-15 font-semibold">{t('retention.title')}</h2>
      <p className="m-0 mt-1 max-w-[72ch] text-15 text-ink-2">{t('retention.intro')}</p>
      {q.isPending && <div className="mt-3" aria-busy="true" aria-label={t('common.loading')}><Skeleton className="h-24 max-w-[731px]" /></div>}
      {q.isError && <div className="mt-3"><ProblemMessage problem={toProblem(q.error)} title={t('retention.failed')} onRetry={() => void q.refetch()} /></div>}
      {q.data && (
        <>
          {!q.data.enabled && <p className="m-0 mt-3 max-w-[72ch] text-15 font-semibold">{t('retention.off')}</p>}
          {q.data.stopped && <p className="m-0 mt-3 max-w-[72ch] text-15"><strong>{t('retention.stopped')}</strong> {q.data.stopped}</p>}
          {q.data.problems.map((p) => (
            <p key={p.resource} className="m-0 mt-3 max-w-[72ch] text-15"><strong>{t('retention.refused', { resource: p.resource })}</strong> {p.error}</p>
          ))}
          {q.data.periods.length > 0 && (
            <div className="mt-3 max-w-[869px]">
              <div className="overflow-x-auto">
                <Table stack aria-label={t('retention.title')} className="min-w-[709px]">
                  <colgroup><col /><col className="w-[160px]" /><col className="w-[263px]" /></colgroup>
                  <THead>
                    <tr>
                      <Th>{t('retention.kind')}</Th>
                      <Th>{t('retention.kept')}</Th>
                      <Th>{t('retention.setBy')}</Th>
                    </tr>
                  </THead>
                  <TBody>
                    {q.data.periods.map((p) => (
                      <Tr key={p.name}>
                        <Td>{t(`retention.field.${p.name.replace('.', '_')}`)}</Td>
                        <Td className="tnum">{kept(p)}</Td>
                        <Td className={p.set_by === 'configuration' ? 'text-ink-2' : undefined}>{t(`retention.by_${p.set_by}`)}</Td>
                      </Tr>
                    ))}
                  </TBody>
                </Table>
              </div>
            </div>
          )}
          {q.data.resources.length > 0 && <p className="m-0 mt-2 text-14 text-ink-2">{t('retention.inForce', { resources: q.data.resources.join(', ') })}</p>}
        </>
      )}
    </section>
  );
}
