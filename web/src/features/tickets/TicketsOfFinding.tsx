import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { askForTickets, getFindingTickets, qk, toProblem } from '@/api';
import { Button, Dialog, DialogContent, ProblemMessage } from '@/components';
import { LinkTicketForm, TicketHands } from './TicketHands';
import { Stands, There, TicketLink } from './ticket';

/**
 * The tickets of one finding and how each one is, or the one that is still to be opened. Whoever may decide on an open finding (canAsk) has one
 * opened here when the policy of the tracker left it out (D291), or links one that is there. Whoever may decide on it at all (canWork) comments
 * on its ticket and gives it to somebody (D292). Nothing for anybody else when it has none.
 */
export function TicketsOfFinding({ findingId, version, owner, canAsk = false, canWork = canAsk }: { findingId: string; version?: number; owner?: string; canAsk?: boolean; canWork?: boolean }) {
  const { t } = useTranslation();
  const [linking, setLinking] = useState(false);
  const q = useQuery({ queryKey: [...qk.tickets.ofFinding(findingId), version], queryFn: ({ signal }) => getFindingTickets(findingId, signal), retry: false });
  if (q.isError) return <ProblemMessage problem={toProblem(q.error)} title={t('ticketing.ticketsFailed')} onRetry={() => void q.refetch()} className="mt-5" />;
  const { tickets = [], waiting, connection, before, can_link } = q.data ?? {};
  const has = tickets.some((x) => x.state !== 'missing');
  const mayAsk = canAsk && !!connection && !has && (!waiting || waiting.status === 'failed');
  if (!tickets.length && !waiting && !mayAsk) return null;
  return (
    <section className="mt-5" aria-labelledby="its-tickets">
      <h3 id="its-tickets" className="m-0 mb-1 text-15 font-semibold">{t('ticketing.ofFinding.title', { count: tickets.length + (waiting ? 1 : 0) || 1 })}</h3>
      <ul className="m-0 list-none p-0 text-15">
        {waiting && (
          <li className="border-b border-rule py-1.5">
            <p className="m-0">{waiting.status === 'failed' ? t('ticketing.ofFinding.failed') : t('ticketing.ofFinding.waiting')}</p>
            {waiting.last_error && <p className="m-0 text-14 text-critical [overflow-wrap:anywhere]">{waiting.last_error}</p>}
            <Link to="/ticketing" search={{ tab: 'queue' }} className="text-14">{t('ticketing.ofFinding.queue')}</Link>
          </li>
        )}
        {tickets.map((row) => (
          <li key={row.id} className="border-b border-rule py-1.5">
            <p className="m-0 [overflow-wrap:anywhere]">
              <TicketLink row={row} /> <span className="text-ink-2">{t('ticketing.ofFinding.in', { connection: row.connector })}</span>
            </p>
            <dl className="m-0 grid grid-cols-[auto_1fr] gap-x-4 text-14 text-ink-2">
              <dt>{t('ticketing.colState')}</dt>
              <dd className="m-0 min-w-0 [overflow-wrap:anywhere]"><Stands row={row} /></dd>
              <dt>{t('ticketing.colThere')}</dt>
              <dd className="m-0 min-w-0 [overflow-wrap:anywhere]"><There row={row} /></dd>
            </dl>
            {canWork && <TicketHands row={row} findingId={findingId} owner={owner} />}
          </li>
        ))}
      </ul>
      {mayAsk && <Ask findingId={findingId} onLink={can_link ? () => setLinking(true) : undefined} label={t(waiting ? 'ticketing.ofFinding.again' : 'ticketing.ofFinding.open')}>
        {waiting ? '' : tickets.length ? t('ticketing.ofFinding.gone') : before ? t('ticketing.ofFinding.before', { connection }) : t('ticketing.ofFinding.none')}
      </Ask>}
      {/* Here and not beside its button: the button goes when the finding has its ticket, and what became of it is still to be read. */}
      <Dialog open={linking} onOpenChange={setLinking}>
        {linking && (
          <DialogContent title={t('ticketing.link.title', { count: 1 })} description={t('ticketing.link.description', { connection })} closeLabel={t('common.close')}>
            <LinkTicketForm target={{ ids: [findingId] }} onDone={() => setLinking(false)} />
          </DialogContent>
        )}
      </Dialog>
    </section>
  );
}

function Ask({ findingId, onLink, label, children }: { findingId: string; onLink?: () => void; label: string; children: string }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const ask = useMutation({
    mutationFn: () => askForTickets({ ids: [findingId] }),
    onSuccess: () => Promise.all([qc.invalidateQueries({ queryKey: qk.tickets.all() }), qc.invalidateQueries({ queryKey: qk.findings.events(findingId) })]),
  });
  const refused = ask.data?.failed?.[0]?.error;
  return (
    <div className="mt-1 text-15">
      {children && <p className="m-0 mb-1.5 text-ink-2">{children}</p>}
      <div className="flex flex-wrap gap-2">
        <Button onClick={() => ask.mutate()} loading={ask.isPending}>{label}</Button>
        {onLink && <Button onClick={onLink}>{t('ticketing.link.action')}</Button>}
      </div>
      {ask.isError && <ProblemMessage problem={toProblem(ask.error)} title={t('ticketing.ofFinding.askFailed')} className="mt-2" />}
      {refused && <p role="alert" className="m-0 mt-1.5 text-14 text-critical">{refused}</p>}
    </div>
  );
}
