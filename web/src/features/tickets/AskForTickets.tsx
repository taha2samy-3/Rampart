import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { askForTickets, qk, toProblem } from '@/api';
import { Button, DialogClose, ProblemMessage } from '@/components';
import { NotTaken, NotTakenList } from './NotTaken';

/** How many tickets the server takes in one request. */
const MOST = 200;

/** Asks for the tickets of many findings, and then says what became of them (D291). */
export function AskForTickets({ target, count, onDone }: { target: { ids: string[] } | { q: string }; count: number; onDone: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const ask = useMutation({ mutationFn: () => askForTickets(target), onSuccess: () => qc.invalidateQueries({ queryKey: qk.tickets.all() }) });

  if (ask.data) {
    return (
      <div className="flex flex-col gap-3 text-15">
        <div role="status">
          <p className="m-0 font-medium">{t('ticketing.ask.result', { count: ask.data.asked })}</p>
          <NotTaken of={ask.data} />
        </div>
        <NotTakenList of={ask.data} title={t('ticketing.ask.failedList')} />
        <div className="flex justify-end"><Button variant="primary" onClick={onDone}>{t('bulk.close')}</Button></div>
      </div>
    );
  }

  const tooMany = count > MOST;
  const emptyFilter = 'q' in target && !target.q.trim();
  return (
    <div className="flex flex-col gap-3 text-15">
      {emptyFilter && <p className="m-0" role="alert">Add a filter before requesting tickets for all matching findings.</p>}
      {tooMany && <p className="m-0" role="alert">{t('ticketing.ask.tooMany', { most: MOST })}</p>}
      {ask.isError && <ProblemMessage problem={toProblem(ask.error)} title={t('ticketing.ask.failedTitle')} />}
      <div className="flex justify-end gap-2 pt-1">
        <DialogClose asChild><Button>{t('edit.cancel')}</Button></DialogClose>
        <Button variant="primary" onClick={() => { if (!emptyFilter) ask.mutate(); }} loading={ask.isPending} disabled={tooMany || emptyFilter}>{t('ticketing.ask.action')}</Button>
      </div>
    </div>
  );
}
