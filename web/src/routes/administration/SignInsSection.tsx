import { useState, type ReactNode } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { endSession, endToken, listRoles, listSessions, listTokens, qk, toProblem } from '@/api';
import type { AccessToken, SignIn } from '@/api/types';
import { Button, Dialog, DialogContent, EmptyState, ProblemMessage, Skeleton, Table, TBody, Td, Th, THead, Tr, useToast } from '@/components';
import { formatDateTime } from '@/lib/format';
import { useRoleName } from './useRoleName';

const When = ({ at, none }: { at?: string; none: string }) => (at ? <time dateTime={at}>{formatDateTime(at)}</time> : <span className="text-ink-2">{none}</span>);

interface ListProps<T> {
  id: string;
  title: string;
  intro: string;
  failed: string;
  none: string;
  queryKey: readonly string[];
  load: (signal?: AbortSignal) => Promise<{ everyone: boolean; total: number; items: T[] }>;
  end: (id: string) => Promise<unknown>;
  /** What is said once it ended, and the name of the button for one of them. */
  ended: (x: T) => string;
  endOne: (x: T) => string;
  /** The word on the button. */
  verb: string;
  /** What to read before one that cannot be made again ends; nothing for the others. */
  warning?: (x: T) => string | undefined;
  head: (everyone: boolean) => ReactNode;
  row: (x: T, everyone: boolean) => ReactNode;
  cols: (everyone: boolean) => ReactNode;
}

function EndableList<T extends { id: string; current: boolean }>(p: ListProps<T>) {
  const { t } = useTranslation();
  const toast = useToast();
  const client = useQueryClient();
  const q = useQuery({ queryKey: p.queryKey, queryFn: ({ signal }) => p.load(signal), retry: false });
  const end = useMutation({
    mutationFn: (x: T) => p.end(x.id),
    onSuccess: (_, x) => toast.info(p.ended(x)),
    onError: (e) => toast.problem(toProblem(e)),
    onSettled: () => client.invalidateQueries({ queryKey: p.queryKey }), // after a refusal too: somebody else may have ended it
  });
  const [asking, setAsking] = useState<T>();
  const data = q.data;
  return (
    <section className="mt-8" aria-labelledby={p.id}>
      <h2 id={p.id} className="text-15 font-semibold">{p.title}</h2>
      <p className="m-0 mt-1 max-w-[72ch] text-15 text-ink-2">{p.intro}</p>
      <div className="mt-3 overflow-x-auto">
        {q.isPending && <div aria-busy="true" aria-label={t('common.loading')}><Skeleton className="h-24 max-w-[731px]" /></div>}
        {q.isError && <ProblemMessage problem={toProblem(q.error)} title={p.failed} onRetry={() => void q.refetch()} />}
        {data?.items.length === 0 && <EmptyState className="p-0 text-left" title={p.none} />}
        {data && data.items.length > 0 && (
          <Table stack aria-label={p.title} className="min-w-[937px]">
            <colgroup>{p.cols(data.everyone)}<col className="w-[137px]" /></colgroup>
            <THead><tr>{p.head(data.everyone)}<Th align="end"><span className="sr-only">{p.verb}</span></Th></tr></THead>
            <TBody>
              {data.items.map((x) => (
                <Tr key={x.id}>
                  {p.row(x, data.everyone)}
                  <Td align="end">
                    {x.current ? <span className="text-ink-2">{t('admin.thisBrowser')}</span> : (
                      <Button className="h-7" loading={end.isPending && end.variables.id === x.id} aria-label={p.endOne(x)} onClick={() => (p.warning?.(x) ? setAsking(x) : end.mutate(x))}>{p.verb}</Button>
                    )}
                  </Td>
                </Tr>
              ))}
            </TBody>
          </Table>
        )}
        {data && data.total > data.items.length && <p className="m-0 mt-2 text-15 text-ink-2">{t('admin.endableMore', { shown: data.items.length, total: data.total })}</p>}
      </div>
      <Dialog open={asking !== undefined} onOpenChange={(open) => !open && setAsking(undefined)}>
        {asking && (
          <DialogContent title={t('admin.tokenAsk')} closeLabel={t('common.close')}>
            <p className="m-0 text-15">{p.warning?.(asking)}</p>
            <div className="mt-4 flex justify-end gap-2">
              <Button onClick={() => setAsking(undefined)}>{t('common.cancel')}</Button>
              <Button variant="primary" onClick={() => { end.mutate(asking); setAsking(undefined); }}>{p.verb}</Button>
            </div>
          </DialogContent>
        )}
      </Dialog>
    </section>
  );
}

/** The browser sessions that are open. An administrator sees and ends everybody's, others their own (docs/16 D268). */
export function SessionsSection() {
  const { t } = useTranslation();
  return (
    <EndableList<SignIn>
      id="sessions-h" title={t('admin.sessionsTitle')} intro={t('admin.sessionsIntro')} failed={t('admin.sessionsFailed')} none={t('admin.sessionsNone')}
      verb={t('admin.sessionVerb')} queryKey={qk.sessions} load={listSessions} end={endSession}
      ended={(s) => t('admin.sessionEnded', { person: s.person })}
      endOne={(s) => t('admin.sessionEnd', { person: s.person, at: formatDateTime(s.signed_in_at) })}
      cols={(everyone) => <>{everyone && <col />}<col className={everyone ? 'w-[171px]' : undefined} /><col className="w-[194px]" /><col className="w-[194px]" /><col className="w-[194px]" /></>}
      head={(everyone) => <>{everyone && <Th>{t('admin.sessionPerson')}</Th>}<Th>{t('admin.sessionWith')}</Th><Th>{t('admin.sessionFrom')}</Th><Th>{t('admin.sessionSeen')}</Th><Th>{t('admin.assistantEnds')}</Th></>}
      row={(s, everyone) => (
        <>
          {everyone && <Td className="truncate" title={s.person}>{s.person}</Td>}
          <Td className="truncate">{s.provider || t('admin.sessionLocal')}</Td>
          <Td><When at={s.signed_in_at} none="" /></Td>
          <Td><When at={s.last_seen_at} none="" /></Td>
          <Td><When at={s.expires_at} none="" /></Td>
        </>
      )}
    />
  );
}

/** The API tokens that are good now, whose they are, and a way to end them (docs/16 D268). The token itself is never shown: Rampart does not keep it. */
export function TokensSection() {
  const { t } = useTranslation();
  const roles = useQuery({ queryKey: qk.roles(), queryFn: ({ signal }) => listRoles(signal), staleTime: 5 * 60_000, retry: false });
  const role = useRoleName(roles.data?.items ?? []);
  return (
    <EndableList<AccessToken>
      id="tokens-h" title={t('admin.tokensTitle')} intro={t('admin.tokensIntro')} failed={t('admin.tokensFailed')} none={t('admin.tokensNone')}
      verb={t('admin.tokenVerb')} warning={(x) => (x.kind === 'server' ? t('admin.tokenWarning', { name: x.name }) : undefined)} queryKey={qk.tokens} load={listTokens} end={endToken}
      ended={(x) => t('admin.tokenEnded', { name: x.name })}
      endOne={(x) => t('admin.tokenEnd', { name: x.name, at: formatDateTime(x.created_at) })}
      cols={() => <><col /><col className="w-[137px]" /><col className="w-[194px]" /><col className="w-[194px]" /><col className="w-[194px]" /></>}
      head={() => <><Th>{t('admin.tokenOf')}</Th><Th>{t('admin.assistantMay')}</Th><Th>{t('admin.tokenMade')}</Th><Th>{t('admin.assistantUsed')}</Th><Th>{t('admin.assistantEnds')}</Th></>}
      row={(x) => (
        <>
          <Td className="py-1.5" title={x.name}>
            <span className="block truncate">{x.name}</span>
            <span className="block truncate text-14 text-ink-2">{x.scan_source ? t('admin.tokenPipelineOf', { source: x.scan_source }) : t(`admin.tokenKind.${x.kind}`)}</span>
          </Td>
          <Td>{x.role === 'ingest' ? t('admin.tokenUploads') : role(x.role)}</Td>
          <Td><When at={x.created_at} none="" /></Td>
          <Td><When at={x.last_used_at} none={t('admin.personNever')} /></Td>
          <Td><When at={x.expires_at} none={t('admin.personNever')} /></Td>
        </>
      )}
    />
  );
}
