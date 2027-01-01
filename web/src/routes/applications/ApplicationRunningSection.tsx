import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { listApplicationRunning, qk, toProblem } from '@/api';
import type { ApplicationPage, RunningImage } from '@/api/types';
import { ProblemMessage, Skeleton, Table, TBody, Td, Th, THead, Tr } from '@/components';
import { BuiltFrom } from '@/features/running/BuiltFrom';
import { shortDigest, workloadKey } from '@/features/running/build';
import { absoluteDateTime, shortAge } from '@/lib/format';

/** What runs of this application in the cluster, and the commit each image was built from (D238). */
export function ApplicationRunningSection({ app }: { app: ApplicationPage }) {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.applications.running(app.id), queryFn: ({ signal }) => listApplicationRunning(app.id, signal), retry: false });
  return (
    <section aria-labelledby="app-running" className="mt-6">
      <h2 id="app-running" className="mb-1 text-16 font-semibold">{t('running.title')}</h2>
      {q.isPending ? (
        <Skeleton className="h-16 w-full" />
      ) : q.isError ? (
        <ProblemMessage problem={toProblem(q.error)} title={t('running.loadFailed')} onRetry={() => void q.refetch()} />
      ) : q.data.items.length === 0 ? (
        <p className="m-0 max-w-[72ch] text-15 text-ink-2">{q.data.configured ? t('running.empty', { slug: app.slug }) : t('running.notConfigured')}</p>
      ) : (
        <>
          <div className="overflow-x-auto">
            <Table stack aria-label={t('running.title')} className="min-w-[869px]">
              <colgroup><col className="w-[27%]" /><col className="w-[34%]" /><col /><col className="w-[103px]" /></colgroup>
              <THead>
                <tr>
                  <Th>{t('running.colWorkload')}</Th>
                  <Th>{t('running.colImage')}</Th>
                  <Th>{t('running.colBuild')}</Th>
                  <Th align="end">{t('running.colSince')}</Th>
                </tr>
              </THead>
              <TBody>
                {q.data.items.map((r) => <Row key={[r.source, workloadKey(r.workload), r.container, r.reference, r.digest].join(' ')} r={r} />)}
              </TBody>
            </Table>
          </div>
          {q.data.more && <p className="m-0 mt-1 text-14 text-ink-2">{t('running.more', { count: q.data.items.length })}</p>}
        </>
      )}
    </section>
  );
}

function Row({ r }: { r: RunningImage }) {
  const { t } = useTranslation();
  return (
    <Tr className="align-top">
      <Td className="whitespace-normal py-1.5">
        <span className="block [overflow-wrap:anywhere]">{r.workload.name}</span>
        <span className="block text-14 text-ink-2">{t('running.where', { kind: r.workload.kind, namespace: r.workload.namespace, cluster: r.workload.cluster })}</span>
      </Td>
      <Td className="whitespace-normal py-1.5">
        <span className="block font-mono text-14 [overflow-wrap:anywhere]">{r.reference}</span>
        <span className="block text-14 text-ink-2">
          {r.digest ? <span className="font-mono" title={r.digest}>{shortDigest(r.digest)}</span> : t('running.noDigest')}, {t('running.pods', { count: r.pods })}
        </span>
      </Td>
      <Td className="whitespace-normal py-1.5"><BuiltFrom build={r.build} /></Td>
      <Td align="end" className="py-1.5 text-ink-2" title={absoluteDateTime(r.first_seen)}>{shortAge(r.first_seen)}</Td>
    </Tr>
  );
}
