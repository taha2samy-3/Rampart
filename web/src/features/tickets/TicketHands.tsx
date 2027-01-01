import { useId, useState, type FormEvent, type ReactNode } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { assignTicket, commentTicket, linkTicket, qk, toProblem, unlinkTicket } from '@/api';
import type { LinkedTicket, TicketSummary } from '@/api/types';
import { Button, Dialog, DialogClose, DialogContent, Input, ProblemMessage, useToast } from '@/components';
import { NotTaken, NotTakenList } from './NotTaken';
import { TicketLink } from './ticket';

type Hand = 'comment' | 'assign' | 'unlink';

/** What was done to a ticket shows on the ticket and on the timeline of its findings. */
function useRefresh() {
  const qc = useQueryClient();
  return () => Promise.all([qc.invalidateQueries({ queryKey: qk.tickets.all() }), qc.invalidateQueries({ queryKey: qk.findings.all() })]);
}

/**
 * What a person does with one ticket of a finding: comment on it, give it to somebody, take the finding off it (D292). A ticket that is gone on
 * its platform can still be taken off, as that is only in Rampart. Only a tracker that can assign tickets offers it.
 */
export function TicketHands({ row, findingId, owner }: { row: TicketSummary; findingId: string; owner?: string }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState<Hand | null>(null);
  const close = () => setOpen(null);
  const gone = row.state === 'missing';
  const can = { comment: !gone, assign: !gone && !!row.can_assign, unlink: true };
  const title = open && t(`ticketing.hands.${open}Title`, { ref: row.external_ref });
  return (
    <div className="mt-1 flex flex-wrap gap-2">
      {(['comment', 'assign', 'unlink'] as const).filter((h) => can[h]).map((h) => (
        <Button key={h} onClick={() => setOpen(h)} aria-label={t(`ticketing.hands.${h}Title`, { ref: row.external_ref })}>{t(`ticketing.hands.${h}`)}</Button>
      ))}
      <Dialog open={!!open} onOpenChange={(o) => !o && close()}>
        {open && title && (
          <DialogContent title={title} description={t(`ticketing.hands.${open}Description`, { connection: row.connector })} closeLabel={t('common.close')}>
            {open === 'comment' && <CommentForm ticket={row} onDone={close} />}
            {open === 'assign' && <AssignForm ticket={row} owner={owner} onDone={close} />}
            {open === 'unlink' && <Unlink ticket={row} findingId={findingId} onDone={close} />}
          </DialogContent>
        )}
      </Dialog>
    </div>
  );
}

/** The end of each of these forms: what went wrong, and the two buttons. */
function Finish({ error, failed, children }: { error: unknown; failed: string; children: ReactNode }) {
  const { t } = useTranslation();
  return (
    <>
      {!!error && <ProblemMessage problem={toProblem(error)} title={failed} next="" />}
      <div className="flex justify-end gap-2 pt-1">
        <DialogClose asChild><Button>{t('edit.cancel')}</Button></DialogClose>
        {children}
      </div>
    </>
  );
}

const submit = (ok: boolean, go: () => void) => (e: FormEvent) => {
  e.preventDefault();
  if (ok) go();
};

function CommentForm({ ticket, onDone }: { ticket: TicketSummary; onDone: () => void }) {
  const { t } = useTranslation();
  const toast = useToast();
  const refresh = useRefresh();
  const id = useId();
  const [text, setText] = useState('');
  const send = useMutation({ mutationFn: () => commentTicket(ticket.id, text.trim()), onSuccess: () => { void refresh(); toast.info(t('ticketing.hands.commentDone', { ref: ticket.external_ref })); onDone(); } });
  const ready = !!text.trim();
  return (
    <form onSubmit={submit(ready, send.mutate)} className="flex flex-col gap-3 text-15">
      <div className="flex flex-col gap-1">
        <label htmlFor={id} className="font-medium">{t('ticketing.hands.text')}</label>
        <textarea id={id} rows={5} maxLength={5000} value={text} onChange={(e) => setText(e.target.value)} className="resize-y rounded-ctl border border-rule bg-surface px-2 py-1.5 text-15 text-ink" />
      </div>
      <Finish error={send.error} failed={t('ticketing.hands.commentFailed')}>
        <Button type="submit" variant="primary" loading={send.isPending} disabled={!ready}>{t('ticketing.hands.commentAction')}</Button>
      </Finish>
    </form>
  );
}

function AssignForm({ ticket, owner = '', onDone }: { ticket: TicketSummary; owner?: string; onDone: () => void }) {
  const { t } = useTranslation();
  const toast = useToast();
  const refresh = useRefresh();
  const id = useId();
  const [email, setEmail] = useState(owner);
  const give = useMutation({
    mutationFn: (to: string) => assignTicket(ticket.id, to),
    onSuccess: (r, to) => {
      void refresh();
      toast.info(to ? t('ticketing.hands.assignDone', { ref: ticket.external_ref, who: r.name || to }) : t('ticketing.hands.assignNobodyDone', { ref: ticket.external_ref }));
      onDone();
    },
  });
  const to = email.trim();
  return (
    <form onSubmit={submit(!!to, () => give.mutate(to))} className="flex flex-col gap-3 text-15">
      <div className="flex flex-col gap-1">
        <label htmlFor={id} className="font-medium">{t('ticketing.hands.who')}</label>
        <Input id={id} type="email" autoComplete="off" value={email} onChange={(e) => setEmail(e.target.value)} aria-describedby={`${id}-help`} />
        <p id={`${id}-help`} className="m-0 text-14 text-ink-2">{t('ticketing.hands.whoHelp')}</p>
      </div>
      <Finish error={give.error} failed={t('ticketing.hands.assignFailed')}>
        {/* Always: a ticket that was just linked may have somebody that Rampart did not read yet. */}
        <Button onClick={() => give.mutate('')} disabled={give.isPending}>{t('ticketing.hands.assignNobody')}</Button>
        <Button type="submit" variant="primary" loading={give.isPending} disabled={!to}>{t('ticketing.hands.assign')}</Button>
      </Finish>
    </form>
  );
}

function Unlink({ ticket, findingId, onDone }: { ticket: TicketSummary; findingId: string; onDone: () => void }) {
  const { t } = useTranslation();
  const toast = useToast();
  const refresh = useRefresh();
  const off = useMutation({ mutationFn: () => unlinkTicket(ticket.id, findingId), onSuccess: () => { void refresh(); toast.info(t('ticketing.hands.unlinkDone', { ref: ticket.external_ref })); onDone(); } });
  return (
    <div className="flex flex-col gap-3 text-15">
      <Finish error={off.error} failed={t('ticketing.hands.unlinkFailed')}>
        <Button variant="primary" onClick={() => off.mutate()} loading={off.isPending}>{t('ticketing.hands.unlink')}</Button>
      </Finish>
    </div>
  );
}

/** Links a ticket that is on the platform already, and then says what became of the findings (D292). */
export function LinkTicketForm({ target, onDone }: { target: { ids: string[] } | { q: string }; onDone: () => void }) {
  const { t } = useTranslation();
  const refresh = useRefresh();
  const id = useId();
  const [ticket, setTicket] = useState('');
  const link = useMutation({ mutationFn: () => linkTicket({ ticket: ticket.trim(), ...target }), onSuccess: () => void refresh() });
  if (link.data) return <Linked result={link.data} onDone={onDone} />;
  const emptyFilter = 'q' in target && !target.q.trim();
  const ready = !!ticket.trim() && !emptyFilter;
  return (
    <form onSubmit={submit(ready, link.mutate)} className="flex flex-col gap-3 text-15">
      {emptyFilter && <p className="m-0" role="alert">Add a filter before linking a ticket to all matching findings.</p>}
      <div className="flex flex-col gap-1">
        <label htmlFor={id} className="font-medium">{t('ticketing.link.ticket')}</label>
        <Input id={id} autoComplete="off" maxLength={2048} value={ticket} onChange={(e) => setTicket(e.target.value)} aria-describedby={`${id}-help`} />
        <p id={`${id}-help`} className="m-0 text-14 text-ink-2">{t('ticketing.link.ticketHelp')}</p>
      </div>
      <Finish error={link.error} failed={t('ticketing.link.failedTitle')}>
        <Button type="submit" variant="primary" loading={link.isPending} disabled={!ready}>{t('ticketing.link.submit')}</Button>
      </Finish>
    </form>
  );
}

function Linked({ result: r, onDone }: { result: LinkedTicket; onDone: () => void }) {
  const { t } = useTranslation();
  return (
    <div className="flex flex-col gap-3 text-15">
      <div role="status">
        <p className="m-0 font-medium">{t('ticketing.link.result', { count: r.linked, ref: r.ticket?.external_ref })}</p>
        {r.ticket && <p className="m-0 [overflow-wrap:anywhere]"><TicketLink row={r.ticket} />{r.title && ` ${r.title}`}</p>}
        <NotTaken of={r} />
        {r.not_told && <p className="m-0 mt-1 [overflow-wrap:anywhere]">{t('ticketing.link.notTold', { why: r.not_told })}</p>}
      </div>
      <NotTakenList of={r} title={t('ticketing.link.failedList')} />
      <div className="flex justify-end"><Button variant="primary" onClick={onDone}>{t('bulk.close')}</Button></div>
    </div>
  );
}
