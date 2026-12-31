import { useTranslation } from 'react-i18next';
import type { TicketSummary } from '@/api/types';
import { absoluteDateTime } from '@/lib/format';
import { externalURL } from '@/lib/nav';

/** The key of a ticket, as a link to it when its tracker gave an address. */
export function TicketLink({ row }: { row: TicketSummary }) {
  const href = externalURL(row.url);
  if (!href) return <>{row.external_ref}</>;
  return (
    <a href={href} target="_blank" rel="noreferrer" className="text-accent hover:underline">
      {row.external_ref}
    </a>
  );
}

/** What Rampart made of the ticket, what it is doing with it, and what it answered to a person who closed it. */
export function Stands({ row }: { row: TicketSummary }) {
  const { t } = useTranslation();
  // Somebody closed it there and Rampart has not agreed: what it answered says how it stands, and "Open" would deny it.
  const answered = row.seen === 'done' && row.state === 'open' && !row.wanted && !!row.answer && row.answer !== 'back';
  return (
    <>
      {!answered && t(`ticketing.ticket.${row.wanted ? (row.given_up ? 'stuck' : 'changing') : 'is'}_${row.wanted || row.state}`, { defaultValue: row.state })}
      {row.error && <span className={`block break-words ${row.given_up ? 'text-critical' : ''}`}>{row.error}</span>}
      {row.held && <span className="block">{t('ticketing.ticket.held')}</span>}
      {row.answer && row.answer !== 'back' && <span className="block text-ink">{t(`ticketing.answer.${row.answer}`, { defaultValue: row.answer })}</span>}
      {row.answer_note && <span className="block break-words">{row.answer_note}</span>}
    </>
  );
}

/** How the ticket stands on its platform, in the words of that platform, and who has it. */
export function There({ row }: { row: TicketSummary }) {
  const { t } = useTranslation();
  if (!row.seen) return <>{t('ticketing.there.notRead')}</>;
  const reason = row.seen === 'done' && row.seen_reason && row.seen_reason !== 'other' ? t(`ticketing.there.reason.${row.seen_reason}`, { defaultValue: '' }) : '';
  return (
    <span title={row.seen_at && t('ticketing.there.readAt', { at: absoluteDateTime(row.seen_at) })}>
      <span className="text-ink">{row.seen_status || t(`ticketing.there.${row.seen}`)}</span>
      {reason && `, ${reason}`}
      {row.seen === 'done' && row.seen_by && <span className="block">{t('ticketing.there.closedBy', { who: row.seen_by })}</span>}
      {row.seen !== 'done' && <span className="block">{row.assignee ? t('ticketing.there.has', { who: row.assignee }) : t('ticketing.there.nobody')}</span>}
    </span>
  );
}
