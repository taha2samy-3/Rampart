import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { listTickets, qk, retryTicket, toProblem } from '@/api';
import { useAccess } from '@/app/useAccess';
import { BAND_LABEL, Button, EmptyState, ProblemMessage, Spinner, Table, TBody, Td, Th, THead, Tr } from '@/components';
import type { Band } from '@/lib/band';
import type { TicketSummary } from '@/api/types';
import { absoluteDateTime } from '@/lib/format';
import { externalURL } from '@/lib/nav';

/** How the ticket stands on its platform, in the words of that platform, and who has it. */
function There({ row }: { row: TicketSummary }) {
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

export function TicketsQueueView() {
  const { t } = useTranslation();
  const { can } = useAccess();
  const mayManage = can(undefined, 'integrations.manage');
  const qc = useQueryClient();
  const [retryingId, setRetryingId] = useState<string | null>(null);
  const [retryError, setRetryError] = useState<string | null>(null);
  const q = useQuery({
    queryKey: qk.tickets.list(),
    queryFn: ({ signal }) => listTickets(signal),
  });

  const retry = async (findingId: string) => {
    setRetryingId(findingId);
    setRetryError(null);
    try {
      await retryTicket(findingId);
      await qc.invalidateQueries({ queryKey: qk.tickets.list() });
    } catch (e) {
      const p = toProblem(e);
      setRetryError(p.detail ?? p.title ?? t('ticketing.retryFailed'));
    } finally {
      setRetryingId(null);
    }
  };

  if (q.isPending) {
    return (
      <div className="flex items-center gap-2 py-8 text-15 text-ink-2">
        <Spinner size={16} /> {t('ticketing.ticketsLoading')}
      </div>
    );
  }
  if (q.isError) {
    return <ProblemMessage problem={toProblem(q.error)} title={t('ticketing.ticketsFailed')} onRetry={() => void q.refetch()} className="mt-4" />;
  }

  const data = q.data;
  if (!data?.configured) {
    return (
      <EmptyState title={t('ticketing.queueNotConfigured')} className="mt-6">
        {t('ticketing.queueNotConfiguredHint')}
      </EmptyState>
    );
  }

  return (
    <div className="mt-4 space-y-8">
      <section aria-labelledby="tq-outbox-heading">
        <div className="mb-2">
          <h2 id="tq-outbox-heading" className="text-16 font-semibold text-ink">{t('ticketing.waitingTitle')}</h2>
        </div>
        {retryError && (
          <p role="alert" className="mb-2 text-15 text-critical">{retryError}</p>
        )}
        {data.outbox.length === 0 ? (
          <p className="m-0 text-15 text-ink-2">{t('ticketing.waitingEmpty')}</p>
        ) : (
          <Table stack aria-label={t('ticketing.waitingTable')}>
            <colgroup><col /><col className="w-[103px]" /><col className="w-[114px]" /><col className="w-[92px]" /><col /><col className="w-[194px]" />{mayManage && <col className="w-[126px]" />}</colgroup>
            <THead>
              <Tr>
                <Th>{t('ticketing.colFinding')}</Th>
                <Th>{t('ticketing.colSeverity')}</Th>
                <Th>{t('ticketing.colStatus')}</Th>
                <Th align="end">{t('ticketing.colAttempts')}</Th>
                <Th>{t('ticketing.colError')}</Th>
                <Th>{t('ticketing.colUpdated')}</Th>
                {mayManage && <Th><span className="sr-only">{t('ticketing.colActions')}</span></Th>}
              </Tr>
            </THead>
            <TBody>
              {data.outbox.map((row) => (
                <Tr key={row.finding_id}>
                  <Td className="font-medium" title={row.finding_title}><Link to="/findings/$id" params={{ id: row.finding_id }}>{row.finding_title || row.finding_id}</Link></Td>
                  <Td className="text-14 text-ink-2">{BAND_LABEL[row.severity as Band] ?? row.severity}</Td>
                  <Td className="text-14">
                    <span className={row.status === 'failed' ? 'font-medium text-critical' : 'text-ink-2'}>{t(`ticketing.outbox.${row.status}`, { defaultValue: row.status })}</span>
                  </Td>
                  <Td align="end">{row.attempts}</Td>
                  <Td className="whitespace-normal break-words py-1.5 text-14 text-critical">{row.last_error}</Td>
                  <Td className="text-14 text-ink-2">{absoluteDateTime(row.updated_at)}</Td>
                  {mayManage && (
                    <Td>
                      {row.status === 'failed' && (
                        <Button
                          variant="ghost"
                          loading={retryingId === row.finding_id}
                          disabled={retryingId !== null}
                          onClick={() => void retry(row.finding_id)}
                        >
                          {retryingId === row.finding_id ? t('ticketing.retrying') : t('ticketing.retry')}
                        </Button>
                      )}
                    </Td>
                  )}
                </Tr>
              ))}
            </TBody>
          </Table>
        )}
      </section>

      <section aria-labelledby="tq-opened-heading">
        <h2 id="tq-opened-heading" className="mb-2 text-16 font-semibold text-ink">{t('ticketing.openedTitle')}</h2>
        {data.tickets.length === 0 ? (
          <p className="m-0 text-15 text-ink-2">{t('ticketing.openedEmpty')}</p>
        ) : (
          <Table stack aria-label={t('ticketing.openedTable')}>
            <colgroup><col className="w-[120px]" /><col /><col className="w-[260px]" /><col className="w-[230px]" /><col className="w-[92px]" /><col className="w-[194px]" /></colgroup>
            <THead>
              <Tr>
                <Th>{t('ticketing.colTicket')}</Th>
                <Th>{t('ticketing.colConnection')}</Th>
                <Th>{t('ticketing.colState')}</Th>
                <Th>{t('ticketing.colThere')}</Th>
                <Th align="end">{t('ticketing.colFindings')}</Th>
                <Th>{t('ticketing.colUpdated')}</Th>
              </Tr>
            </THead>
            <TBody>
              {data.tickets.map((row) => {
                const href = externalURL(row.url);
                return (
                <Tr key={row.id}>
                  <Td className="font-mono text-14">
                    {href ? (
                      <a href={href} target="_blank" rel="noreferrer" className="text-accent hover:underline">
                        {row.external_ref}
                      </a>
                    ) : (
                      row.external_ref
                    )}
                  </Td>
                  <Td>{row.connector}</Td>
                  <Td className="whitespace-normal py-1.5 text-14 text-ink-2">
                    {t(`ticketing.ticket.${row.wanted ? (row.given_up ? 'stuck' : 'changing') : 'is'}_${row.wanted || row.state}`, { defaultValue: row.state })}
                    {row.error && <span className={`block break-words ${row.given_up ? 'text-critical' : ''}`}>{row.error}</span>}
                    {row.held && <span className="block">{t('ticketing.ticket.held')}</span>}
                    {row.answer && row.answer !== 'back' && <span className="block text-ink">{t(`ticketing.answer.${row.answer}`, { defaultValue: row.answer })}</span>}
                    {row.answer_note && <span className="block break-words">{row.answer_note}</span>}
                  </Td>
                  <Td className="whitespace-normal break-words py-1.5 text-14 text-ink-2"><There row={row} /></Td>
                  <Td align="end">{row.finding_count}</Td>
                  <Td className="text-14 text-ink-2">{absoluteDateTime(row.updated_at)}</Td>
                </Tr>
                );
              })}
            </TBody>
          </Table>
        )}
      </section>
    </div>
  );
}
