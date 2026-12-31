import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { askForTickets, qk, toProblem } from '@/api';
import { Button, DialogClose, ProblemMessage } from '@/components';

/** How many tickets the server takes in one request. */
const MOST = 200;

/** Asks for the tickets of many findings, and then says what became of them (D291). */
export function AskForTickets({ target, count, onDone }: { target: { ids: string[] } | { q: string }; count: number; onDone: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const ask = useMutation({ mutationFn: () => askForTickets(target), onSuccess: () => qc.invalidateQueries({ queryKey: qk.tickets.all() }) });

  if (ask.data) {
    const { asked, has_ticket: has, not_open: closed } = ask.data;
    const failed = ask.data.failed ?? [];
    return (
      <div className="flex flex-col gap-3 text-15">
        <div role="status">
          <p className="m-0 font-medium">{t('ticketing.ask.result', { count: asked })}</p>
          {has > 0 && <p className="m-0">{t('ticketing.ask.hasTicket', { count: has })}</p>}
          {closed > 0 && <p className="m-0">{t('ticketing.ask.notOpen', { count: closed })}</p>}
        </div>
        {failed.length > 0 && (
          <section aria-label={t('ticketing.ask.failedList')}>
            <h3 className="m-0 mb-1 text-15 font-semibold">{t('ticketing.ask.failedList')}</h3>
            <ul className="m-0 list-none p-0">
              {failed.map((x) => (
                <li key={x.id} className="border-b border-rule py-1"><span className="font-mono text-14">{x.id.slice(0, 8)}</span> {x.error}</li>
              ))}
            </ul>
          </section>
        )}
        <div className="flex justify-end"><Button variant="primary" onClick={onDone}>{t('bulk.close')}</Button></div>
      </div>
    );
  }

  const tooMany = count > MOST;
  return (
    <div className="flex flex-col gap-3 text-15">
      {tooMany && <p className="m-0" role="alert">{t('ticketing.ask.tooMany', { most: MOST })}</p>}
      {ask.isError && <ProblemMessage problem={toProblem(ask.error)} title={t('ticketing.ask.failedTitle')} />}
      <div className="flex justify-end gap-2 pt-1">
        <DialogClose asChild><Button>{t('edit.cancel')}</Button></DialogClose>
        <Button variant="primary" onClick={() => ask.mutate()} loading={ask.isPending} disabled={tooMany}>{t('ticketing.ask.action')}</Button>
      </div>
    </div>
  );
}
