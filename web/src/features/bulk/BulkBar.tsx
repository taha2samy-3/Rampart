import { useId, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { bulkTriage, listTicketTrackers, qk, toProblem } from '@/api';
import type { BulkResult, FindingState, TriageBody } from '@/api/types';
import { Button, Dialog, DialogClose, DialogContent, Input, ProblemMessage, Select } from '@/components';
import { CampaignForm } from '@/features/campaigns/CampaignForm';
import { AskForTickets } from '@/features/tickets/AskForTickets';
import { LinkTicketForm } from '@/features/tickets/TicketHands';
import { TeamInput } from '@/features/triage/TeamInput';
import { splitTags } from '@/features/triage/EditDialog';
import { JUSTIFICATIONS } from '@/lib/triage';

/** States a bulk change may set; each finding still takes only the moves the server allows (D38). */
const BULK_STATES: FindingState[] = ['under_investigation', 'affected', 'not_affected', 'out_of_scope', 'fixed'];

/**
 * The bar under the list while findings are selected (docs/13 section 5: "Bulk bar appears on selection").
 * "Select all N matching" switches from ids to the filter, so a change can reach findings not loaded yet.
 */
export function BulkBar({
  ids,
  all,
  total,
  totalMore,
  q,
  onSelectAll,
  onClear,
  canTriage = true,
  canCampaign = false,
  onCampaign,
}: {
  ids: string[];
  all: boolean;
  total: number | undefined;
  /** There are more than total. */
  totalMore?: boolean;
  q: string;
  onSelectAll: () => void;
  onClear: () => void;
  canTriage?: boolean;
  /** The caller may start a campaign somewhere; the server decides for the findings picked (D240). */
  canCampaign?: boolean;
  onCampaign?: (id: string) => void;
}) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const [starting, setStarting] = useState(false);
  const [asking, setAsking] = useState(false);
  const [linking, setLinking] = useState(false);
  const trackers = useQuery({ queryKey: qk.tickets.trackers(), queryFn: ({ signal }) => listTicketTrackers(signal), enabled: canTriage, retry: false });
  const tracker = trackers.data?.states.find((s) => s.active);
  const connection = tracker?.connector;
  const emptyFilter = all && !q.trim();
  const count = all ? (total ?? ids.length) : ids.length;
  return (
    <div role="region" aria-label={t('bulk.action')} className="flex flex-wrap items-center gap-2 border-t border-rule bg-chrome px-3 py-2 text-15">
      <span aria-live="polite" className="font-medium">
        {all ? t(totalMore ? 'bulk.allMatchingMore' : 'bulk.allMatching', { count }) : t('bulk.selected', { count })}
      </span>
      {!all && total !== undefined && total > ids.length && (
        <Button onClick={onSelectAll}>{t(totalMore ? 'bulk.selectAllMore' : 'bulk.selectAll', { count: total })}</Button>
      )}
      <span className="flex-1" />
      {canCampaign && <Button onClick={() => setStarting(true)}>{t('campaign.startOne')}</Button>}
      {canTriage && connection && (
        <Button onClick={() => setAsking(true)} disabled={emptyFilter} title={emptyFilter ? 'Add a filter before requesting tickets for all matching findings' : undefined}>
          {t('ticketing.ask.action')}
        </Button>
      )}
      {canTriage && connection && tracker?.can_find && (
        <Button onClick={() => setLinking(true)} disabled={emptyFilter} title={emptyFilter ? 'Add a filter before linking a ticket to all matching findings' : undefined}>
          {t('ticketing.link.action')}
        </Button>
      )}
      {canTriage && <Button variant="primary" onClick={() => setOpen(true)}>{t('bulk.action')}</Button>}
      <Button onClick={onClear}>{t('bulk.clear')}</Button>
      <Dialog open={starting} onOpenChange={setStarting}>
        {starting && (
          <DialogContent title={t('campaign.startTitle')} description={all ? t('campaign.fromFilter') : t('campaign.fromPicked', { count })} closeLabel={t('common.close')}>
            <CampaignForm target={all ? { q } : { finding_ids: ids }} onCancel={() => setStarting(false)} onDone={(g) => { setStarting(false); onClear(); onCampaign?.(g.id); }} />
          </DialogContent>
        )}
      </Dialog>
      <Dialog open={asking} onOpenChange={setAsking}>
        {asking && connection && (
          <DialogContent
            title={all ? t('ticketing.ask.titleAll') : t('ticketing.ask.title', { count })}
            description={t('ticketing.ask.description', { connection })}
            closeLabel={t('common.close')}
          >
            <AskForTickets target={all ? { q } : { ids }} count={count} onDone={() => { setAsking(false); onClear(); }} />
          </DialogContent>
        )}
      </Dialog>
      <Dialog open={linking} onOpenChange={setLinking}>
        {linking && connection && (
          <DialogContent
            title={all ? t('ticketing.link.titleAll') : t('ticketing.link.title', { count })}
            description={t('ticketing.link.description', { connection })}
            closeLabel={t('common.close')}
          >
            <LinkTicketForm target={all ? { q } : { ids }} onDone={() => { setLinking(false); onClear(); }} />
          </DialogContent>
        )}
      </Dialog>
      <Dialog open={open} onOpenChange={setOpen}>
        {open && (
          <DialogContent
            title={all ? t('bulk.titleAll') : t('bulk.title', { count })}
            description={t('bulk.description')}
            closeLabel={t('common.close')}
          >
            <BulkForm target={all ? { q } : { ids }} onDone={() => { setOpen(false); onClear(); }} />
          </DialogContent>
        )}
      </Dialog>
    </div>
  );
}

function BulkForm({ target, onDone }: { target: { ids: string[] } | { q: string }; onDone: () => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const [state, setState] = useState<FindingState | ''>('');
  const [justification, setJustification] = useState<string>(JUSTIFICATIONS[0]);
  const [owner, setOwner] = useState('');
  const [team, setTeam] = useState('');
  const [addTags, setAddTags] = useState('');
  const [removeTags, setRemoveTags] = useState('');
  const [note, setNote] = useState('');
  const [result, setResult] = useState<BulkResult | null>(null);
  const ids = { state: useId(), just: useId(), owner: useId(), team: useId(), add: useId(), remove: useId(), note: useId() };

  const patch: TriageBody = {};
  if (state) patch.state = state;
  if (state === 'not_affected') patch.justification = justification;
  const o = owner.trim();
  if (o) patch.owner = o.toLowerCase() === 'nobody' ? '' : o;
  const tm = team.trim();
  if (tm) patch.team = tm.toLowerCase() === 'nobody' ? '' : tm;
  if (splitTags(addTags).length) patch.addTags = splitTags(addTags);
  if (splitTags(removeTags).length) patch.removeTags = splitTags(removeTags);
  if (note.trim()) patch.note = note.trim();
  const changed = Object.keys(patch).some((k) => k !== 'justification');

  const mutation = useMutation({
    mutationFn: () => bulkTriage({ ...target, patch }),
    onSuccess: (r) => {
      void qc.invalidateQueries({ queryKey: qk.findings.all() });
      setResult(r);
    },
  });
  const problem = mutation.isError ? toProblem(mutation.error) : null;

  if (result) {
    const failed = result.failed ?? [];
    return (
      <div className="flex flex-col gap-3 text-15">
        <p className="m-0" role="status">{t('bulk.result', { updated: result.updated, unchanged: result.unchanged, failed: failed.length })}</p>
        {failed.length > 0 && (
          <section aria-label={t('bulk.failedList')}>
            <h3 className="m-0 mb-1 text-15 font-semibold">{t('bulk.failedList')}</h3>
            <ul className="m-0 list-none p-0">
              {failed.map((x) => (
                <li key={x.id} className="border-b border-rule py-1">
                  <span className="font-mono text-14">{x.id.slice(0, 8)}</span> {x.error}
                </li>
              ))}
            </ul>
          </section>
        )}
        <div className="flex justify-end">
          <Button variant="primary" onClick={onDone}>{t('bulk.close')}</Button>
        </div>
      </div>
    );
  }

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (changed) mutation.mutate();
      }}
      className="flex flex-col gap-3 text-15"
    >
      <div className="flex flex-col gap-1">
        <label htmlFor={ids.state} className="font-medium">{t('bulk.state')}</label>
        <Select
          label={t('bulk.state')}
          value={state}
          onValueChange={(v) => setState(v as FindingState | '')}
          options={[{ value: '', label: t('bulk.stateKeep') }, ...BULK_STATES.map((s) => ({ value: s, label: t(`state.${s}`, { defaultValue: s }) }))]}
        />
      </div>
      {state === 'not_affected' && (
        <div className="flex flex-col gap-1">
          <label htmlFor={ids.just} className="font-medium">{t('triage.justification')}</label>
          <Select
            label={t('triage.justification')}
            value={justification}
            onValueChange={setJustification}
            options={JUSTIFICATIONS.map((j) => ({ value: j, label: t(`triage.justifications.${j}`) }))}
          />
        </div>
      )}
      <div className="flex flex-col gap-1">
        <label htmlFor={ids.owner} className="font-medium">{t('bulk.owner')}</label>
        <Input id={ids.owner} autoComplete="off" value={owner} onChange={(e) => setOwner(e.target.value)} />
        <p className="m-0 text-14 text-ink-2">{t('bulk.ownerHelp')}</p>
      </div>
      <div className="flex flex-col gap-1">
        <label htmlFor={ids.team} className="font-medium">{t('bulk.team')}</label>
        <TeamInput id={ids.team} value={team} onChange={setTeam} describedBy={`${ids.team}-help`} />
        <p id={`${ids.team}-help`} className="m-0 text-14 text-ink-2">{t('bulk.teamHelp')}</p>
      </div>
      <div className="flex flex-col gap-1">
        <label htmlFor={ids.add} className="font-medium">{t('bulk.addTags')}</label>
        <Input id={ids.add} value={addTags} onChange={(e) => setAddTags(e.target.value)} />
      </div>
      <div className="flex flex-col gap-1">
        <label htmlFor={ids.remove} className="font-medium">{t('bulk.removeTags')}</label>
        <Input id={ids.remove} value={removeTags} onChange={(e) => setRemoveTags(e.target.value)} />
        <p className="m-0 text-14 text-ink-2">{t('edit.tagsHelp')}</p>
      </div>
      <div className="flex flex-col gap-1">
        <label htmlFor={ids.note} className="font-medium">{t('triage.note')}</label>
        <Input id={ids.note} value={note} onChange={(e) => setNote(e.target.value)} />
      </div>
      {problem && (
        <ProblemMessage
          problem={problem}
          title={problem.status === 422 ? t('bulk.tooMany') : t('edit.failedTitle')}
        />
      )}
      <div className="flex justify-end gap-2 pt-1">
        <DialogClose asChild>
          <Button>{t('edit.cancel')}</Button>
        </DialogClose>
        <Button type="submit" variant="primary" loading={mutation.isPending} disabled={!changed}>
          {t('bulk.submit')}
        </Button>
      </div>
    </form>
  );
}
