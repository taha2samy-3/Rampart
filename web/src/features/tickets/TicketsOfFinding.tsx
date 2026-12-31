import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { getFindingTickets, qk, toProblem } from '@/api';
import { ProblemMessage } from '@/components';
import { Stands, There, TicketLink } from './ticket';

/** The tickets of one finding and how each one is, or the one that is still to be opened. Nothing for a finding that has none. */
export function TicketsOfFinding({ findingId, version }: { findingId: string; version?: number }) {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: [...qk.tickets.ofFinding(findingId), version], queryFn: ({ signal }) => getFindingTickets(findingId, signal), retry: false });
  if (q.isError) return <ProblemMessage problem={toProblem(q.error)} title={t('ticketing.ticketsFailed')} onRetry={() => void q.refetch()} className="mt-5" />;
  const { tickets = [], waiting } = q.data ?? {};
  if (!tickets.length && !waiting) return null;
  return (
    <section className="mt-5" aria-labelledby="its-tickets">
      <h3 id="its-tickets" className="m-0 mb-1 text-15 font-semibold">{t('ticketing.ofFinding.title', { count: tickets.length + (waiting ? 1 : 0) })}</h3>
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
          </li>
        ))}
      </ul>
    </section>
  );
}
