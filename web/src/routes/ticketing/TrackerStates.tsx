import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { decideHeldTickets, listTicketTrackers, qk, retryTicketTracker, toProblem } from '@/api';
import type { TrackerState } from '@/api/types';
import { useAccess } from '@/app/useAccess';
import { Button, ProblemMessage } from '@/components';
import { IconPause, IconWarning } from '@/components/icons';
import { absoluteDateTime } from '@/lib/format';

/** What needs a person before tickets go on: a tracker that does not work, and older tickets that somebody has to decide about (D281). `only`: of one tracker. */
export function TrackerStates({ only }: { only?: string }) {
  const q = useQuery({ queryKey: qk.tickets.trackers(), queryFn: ({ signal }) => listTicketTrackers(signal) });
  const states = (q.data?.states ?? []).filter((s) => only === undefined || s.connector === only);
  const troubled = states.filter((s) => s.health.state !== 'working');
  const held = states.filter((s) => s.held > 0);
  if (!q.isError && troubled.length + held.length === 0) return null;
  return (
    <div className="mt-4 space-y-4">
      {q.isError && (
        <ProblemMessage
          problem={toProblem(q.error)}
          title={q.data ? 'Tracker health could not be refreshed (showing last known status)' : 'Tracker health could not be checked'}
          onRetry={() => void q.refetch()}
        />
      )}
      {troubled.map((s) => <Trouble key={`trouble:${s.connector}`} s={s} />)}
      {held.map((s) => <Held key={`held:${s.connector}`} s={s} />)}
    </div>
  );
}

function useDecision<T>(send: (arg: T) => Promise<unknown>) {
  const qc = useQueryClient();
  return useMutation({ mutationFn: send, onSuccess: () => qc.invalidateQueries({ queryKey: qk.tickets.all() }) });
}

function Failed({ error }: { error: unknown }) {
  const { t } = useTranslation();
  if (!error) return null;
  const p = toProblem(error);
  return <p role="alert" className="m-0 mt-1 text-critical">{p.detail ?? p.title ?? t('ticketing.state.failed')}</p>;
}

function Trouble({ s }: { s: TrackerState }) {
  const { t } = useTranslation();
  const mayManage = useAccess().can(undefined, 'integrations.manage');
  const retry = useDecision(() => retryTicketTracker(s.connector));
  const refused = s.health.state === 'paused';
  const name = s.connector || t('ticketing.state.noName');
  const Icon = refused ? IconWarning : IconPause;
  return (
    <section aria-label={t(`ticketing.state.${s.health.state}`, { name })} className={`border-s-2 ps-3 text-15 ${refused ? 'border-critical' : 'border-medium'}`}>
      <h2 className="m-0 flex items-start gap-1.5 text-15 font-semibold text-ink">
        <Icon width={16} height={16} className={`mt-1 shrink-0 ${refused ? 'text-critical' : 'text-ink-2'}`} />
        {t(`ticketing.state.${s.health.state}`, { name })}
      </h2>
      {s.health.message && <p className="m-0 mt-0.5 break-words text-ink">{s.health.message}</p>}
      <p className="m-0 mt-0.5 max-w-[80ch] text-ink-2">
        {t('ticketing.state.nothingLost')}
        {s.health.next_try_at && ` ${t('ticketing.state.nextTry', { at: absoluteDateTime(s.health.next_try_at) })}`}
      </p>
      {mayManage && (
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <Button loading={retry.isPending} onClick={() => retry.mutate(undefined)}>{t('ticketing.state.tryNow')}</Button>
          {retry.isSuccess && <p role="status" className="m-0 text-ink-2">{t('ticketing.state.trying')}</p>}
        </div>
      )}
      <Failed error={retry.error} />
    </section>
  );
}

function Held({ s }: { s: TrackerState }) {
  const { t } = useTranslation();
  const mayManage = useAccess().can(undefined, 'integrations.manage');
  const decide = useDecision((follow: boolean) => decideHeldTickets(s.connector, follow));
  const title = t('ticketing.state.held', { count: s.held, name: s.connector });
  return (
    <section aria-label={title} className="border-s-2 border-accent ps-3 text-15">
      <h2 className="m-0 text-15 font-semibold text-ink">{title}</h2>
      <p className="m-0 mt-0.5 max-w-[80ch] text-ink-2">{t('ticketing.state.heldHelp', { name: s.connector })}</p>
      {mayManage ? (
        <div className="mt-2 flex flex-wrap gap-2">
          <Button variant="primary" loading={decide.isPending && decide.variables === true} disabled={decide.isPending} onClick={() => decide.mutate(true)}>{t('ticketing.state.follow')}</Button>
          <Button loading={decide.isPending && decide.variables === false} disabled={decide.isPending} onClick={() => decide.mutate(false)}>{t('ticketing.state.leave')}</Button>
        </div>
      ) : <p className="m-0 mt-1 text-ink-2">{t('ticketing.state.heldAdmin')}</p>}
      <Failed error={decide.error} />
    </section>
  );
}
