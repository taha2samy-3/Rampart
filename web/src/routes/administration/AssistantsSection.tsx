import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { disconnectAssistant, listAssistants, qk, toProblem } from '@/api';
import type { Assistant } from '@/api/types';
import { Button, CommandLine, EmptyState, ProblemMessage, Skeleton, Table, TBody, Td, Th, THead, Tr, useToast } from '@/components';
import { formatDateTime } from '@/lib/format';

/** The host an assistant went back to, or undefined for an application on the person's own computer. */
function hostOf(address: string): string | undefined {
  try {
    const { hostname } = new URL(address);
    return ['localhost', '127.0.0.1', '[::1]'].includes(hostname) ? undefined : hostname;
  } catch {
    return address;
  }
}

/** The AI assistants that people connected, how to connect one, and a way to end it (docs/16 D242). An administrator sees everybody's, others their own. */
export function AssistantsSection() {
  const { t } = useTranslation();
  const toast = useToast();
  const client = useQueryClient();
  const q = useQuery({ queryKey: qk.assistants, queryFn: ({ signal }) => listAssistants(signal), retry: false });
  const end = useMutation({
    mutationFn: (a: Assistant) => disconnectAssistant(a.id),
    onSuccess: (_, a) => {
      toast.info(t('admin.assistantGone', { name: a.client || t('admin.assistantNoName') }));
      return client.invalidateQueries({ queryKey: qk.assistants });
    },
    onError: (e) => toast.problem(toProblem(e)),
  });
  const data = q.data;
  return (
    <section className="mt-8" aria-labelledby="assistants-h">
      <h2 id="assistants-h" className="text-15 font-semibold">{t('admin.assistantsTitle')}</h2>
      <p className="m-0 mt-1 max-w-[72ch] text-15 text-ink-2">{t('admin.assistantsIntro')}</p>
      {q.isPending && <div className="mt-3" aria-busy="true" aria-label={t('common.loading')}><Skeleton className="h-24 max-w-[731px]" /></div>}
      {q.isError && <div className="mt-3"><ProblemMessage problem={toProblem(q.error)} title={t('admin.assistantsFailed')} onRetry={() => void q.refetch()} /></div>}
      {data && (
        <>
          <dl className="m-0 mt-3 grid max-w-[731px] grid-cols-[minmax(0,1fr)] gap-3">
            <div>
              <dt className="mb-1 text-15">{t(data.url ? 'admin.assistantsUrl' : 'admin.assistantsOff')}</dt>
              {data.url && <dd className="m-0"><CommandLine command={data.url} /></dd>}
            </div>
            <div>
              <dt className="mb-1 text-15">{t('admin.assistantsCli')}</dt>
              <dd className="m-0"><CommandLine command="rampart mcp" /></dd>
            </div>
          </dl>
          <div className="mt-4 overflow-x-auto">
            {data.items.length === 0 ? (
              data.url && <EmptyState className="p-0 text-left" title={t(data.everyone ? 'admin.assistantsNone' : 'admin.assistantsNoneOwn')} />
            ) : (
              <Table stack aria-label={t('admin.assistantsTitle')} className="min-w-[937px]">
                <colgroup><col />{data.everyone && <col className="w-[229px]" />}<col className="w-[171px]" /><col className="w-[194px]" /><col className="w-[137px]" /><col className="w-[137px]" /></colgroup>
                <THead>
                  <tr>
                    <Th>{t('admin.assistant')}</Th>
                    {data.everyone && <Th>{t('admin.assistantPerson')}</Th>}
                    <Th>{t('admin.assistantMay')}</Th>
                    <Th>{t('admin.assistantUsed')}</Th>
                    <Th>{t('admin.assistantEnds')}</Th>
                    <Th align="end"><span className="sr-only">{t('admin.disconnect')}</span></Th>
                  </tr>
                </THead>
                <TBody>
                  {data.items.map((a) => {
                    const name = a.client || t('admin.assistantNoName');
                    return (
                      <Tr key={a.id}>
                        <Td className="py-1.5" title={a.address}>
                          <span className="block truncate">{name}</span>
                          <span className="block truncate text-14 text-ink-2">{hostOf(a.address) ?? t('admin.assistantLocal')}</span>
                        </Td>
                        {data.everyone && <Td className="truncate" title={a.person}>{a.person}</Td>}
                        <Td>{t(a.may_write ? 'admin.assistantWrites' : 'admin.assistantReads')}</Td>
                        <Td>{a.last_used_at ? <time dateTime={a.last_used_at}>{formatDateTime(a.last_used_at)}</time> : <span className="text-ink-2">{t('admin.personNever')}</span>}</Td>
                        <Td><time dateTime={a.expires_at}>{new Date(a.expires_at).toLocaleDateString(undefined, { dateStyle: 'medium' })}</time></Td>
                        <Td align="end">
                          <Button variant="ghost" className="h-7" loading={end.isPending && end.variables.id === a.id} aria-label={t('admin.disconnectOne', { name, person: a.person })} onClick={() => end.mutate(a)}>
                            {t('admin.disconnect')}
                          </Button>
                        </Td>
                      </Tr>
                    );
                  })}
                </TBody>
              </Table>
            )}
          </div>
        </>
      )}
    </section>
  );
}
