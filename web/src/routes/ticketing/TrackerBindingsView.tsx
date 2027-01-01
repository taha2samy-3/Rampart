import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useState } from 'react';
import type { TFunction } from 'i18next';
import { useTranslation } from 'react-i18next';
import { listConnectors, listTicketTrackers, qk, toProblem } from '@/api';
import type { ConnectorSummary, TrackerState } from '@/api/types';
import { useAccess } from '@/app/useAccess';
import { Button, EmptyState, ProblemMessage, Spinner, Table, TBody, Td, Th, THead, Tr } from '@/components';
import { absoluteDateTime } from '@/lib/format';
import { ConnectorCatalogueDialog } from '@/features/connectors/ConnectorCatalogueDialog';

/** The server says each connector's kind from its catalogue (docs/50), so a new tracker type appears here unasked. */
function isTrackerConnector(c: Pick<ConnectorSummary, 'kind'>): boolean {
  return c.kind === 'tracker';
}

/** The tracker a connection uses, and the project when it names one. */
function target(t: TFunction, tracker: string, project?: string): string {
  return project ? t('ticketing.inProject', { tracker, project }) : tracker;
}

function bindingTarget(t: TFunction, c: ConnectorSummary): string {
  const ext = c.spec?.externalTracker as { trackerRef?: { name?: string }; defaultProject?: string } | undefined;
  return c.type === 'externalTracker' && ext?.trackerRef?.name ? target(t, ext.trackerRef.name, ext.defaultProject) : c.type;
}

/** The way to the screen of the tracker, for those who may set it up. */
function TrackerName({ name, link }: { name: string; link: boolean }) {
  const { t } = useTranslation();
  if (!link) return <>{name}</>;
  return (
    <>
      <span className="block break-words">{name}</span>
      <Link to="/ticketing/$name" params={{ name }} className="text-14 font-normal" aria-label={t('ticketing.screen.openFor', { name })}>{t('ticketing.screen.go')}</Link>
    </>
  );
}

/** Whether the platform reaches Rampart: whoever sets a webhook up looks here first. */
function LastMessage({ s }: { s?: TrackerState }) {
  const { t } = useTranslation();
  if (s?.hook_error) return <span className="text-critical">{t('ticketing.back.refused', { at: absoluteDateTime(s.hook_error_at), why: s.hook_error })}</span>;
  return <>{s?.last_hook_at ? t('ticketing.back.lastMessage', { at: absoluteDateTime(s.last_hook_at) }) : t('ticketing.back.noMessage')}</>;
}

export function TrackerBindingsView() {
  const { t } = useTranslation();
  const [showCatalogue, setShowCatalogue] = useState(false);
  const mayManage = useAccess().can(undefined, 'integrations.manage');

  const ttQuery = useQuery({
    queryKey: qk.tickets.trackers(),
    queryFn: ({ signal }) => listTicketTrackers(signal),
  });
  const q = useQuery({
    queryKey: qk.connectors.list(),
    queryFn: ({ signal }) => listConnectors(signal),
  });

  if (q.isPending || ttQuery.isPending) {
    return (
      <div className="flex items-center gap-2 py-8 text-15 text-ink-2">
        <Spinner size={16} /> {t('ticketing.bindingsLoading')}
      </div>
    );
  }
  if (q.isError) {
    return <ProblemMessage problem={toProblem(q.error)} title={t('ticketing.bindingsFailed')} onRetry={() => void q.refetch()} className="mt-4" />;
  }
  if (ttQuery.isError) {
    return <ProblemMessage problem={toProblem(ttQuery.error)} title={t('ticketing.bindingsFailed')} onRetry={() => void ttQuery.refetch()} className="mt-4" />;
  }

  const ticketTrackers = ttQuery.data.items;
  const states = new Map(ttQuery.data.states.map((s) => [s.connector, s]));
  /** What the check said, how many findings the connection leaves out because they were open before it, and what comes back from it. */
  const note = (name: string, msg?: string) => {
    const s = states.get(name);
    return (
      <>
        {msg}
        {s?.active && s.before > 0 && <span className="block">{t('ticketing.state.before', { count: s.before })}</span>}
        {s?.last_read_at && <span className="block">{t('ticketing.back.read', { at: absoluteDateTime(s.last_read_at) })}</span>}
        {s?.active && s.cannot_read && <span className="block">{t('ticketing.back.cannotRead')}</span>}
      </>
    );
  };
  const trackers = (q.data ?? []).filter(isTrackerConnector);
  const hooks = [
    ...ticketTrackers.map((x) => ({ name: x.name, url: x.status?.webhookURL })),
    ...trackers.map((c) => ({ name: c.name, url: c.webhook_url })),
  ].flatMap((h) => (h.url ? [{ name: h.name, url: new URL(h.url, window.location.origin).href }] : [])); // whole, to be copied
  /** Both ways: its tickets are read, or it sends what happens to them. */
  const direction = (name: string, own = 'outbound') => (states.get(name)?.last_read_at || hooks.some((h) => h.name === name) ? 'bidirectional' : own);
  const totalCount = ticketTrackers.length + trackers.length;

  return (
    <div className="mt-4 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="max-w-2xl text-15 text-ink-2">{t('ticketing.bindingsNote')}</p>
        <Button variant="primary" onClick={() => setShowCatalogue(true)}>
          {t('ticketing.newBinding')}
        </Button>
      </div>

      {totalCount === 0 ? (
        <EmptyState title={t('ticketing.bindingsEmpty')}>
          {t('ticketing.bindingsEmptyHint')}
        </EmptyState>
      ) : (
        <div className="overflow-x-auto"><Table stack aria-label={t('ticketing.bindingsTable')} className="min-w-[760px]">
          <colgroup><col /><col /><col className="w-[130px]" /><col className="w-[170px]" /><col className="w-[36%]" /></colgroup>
          <THead>
            <Tr>
              <Th>{t('ticketing.colConnection')}</Th>
              <Th>{t('ticketing.colTracker')}</Th>
              <Th>{t('ticketing.colDirection')}</Th>
              <Th>{t('ticketing.colStatus')}</Th>
              <Th>{t('ticketing.colMessage')}</Th>
            </Tr>
          </THead>
          <TBody>
            {ticketTrackers.map((tt) => {
              const ready = tt.status?.conditions?.find((x) => x.type === 'Ready');
              const statusVal = ready?.status ?? 'Unknown';
              const msg = ready?.message;
              return (
                <Tr key={`tt:${tt.namespace ?? ''}:${tt.name}`}>
                  <Td className="font-medium text-ink"><TrackerName name={tt.name} link={mayManage} /></Td>
                  <Td>{target(t, tt.spec.trackerRef.name, tt.spec.defaultProject)}</Td>
                  <Td className="text-14 text-ink-2">{t(`ticketing.direction.${direction(tt.name)}`)}</Td>
                  <Td className="text-14">
                    {!tt.enabled ? (
                      <span className="text-ink-2">{t('ticketing.off')}</span>
                    ) : statusVal === 'True' ? (
                      t('ticketing.status_ready')
                    ) : statusVal === 'False' ? (
                      <span className="font-medium text-critical">{t('ticketing.notConnected', { reason: ready?.reason || t('ticketing.unknownReason') })}</span>
                    ) : (
                      <span className="text-ink-2">{t('ticketing.notChecked')}</span>
                    )}
                  </Td>
                  <Td className="whitespace-normal break-words py-1.5 text-14 text-ink-2">{note(tt.name, msg)}</Td>
                </Tr>
              );
            })}
            {trackers.map((c) => {
              const cond = c.status?.conditions?.find((x) => x.type === 'Connected');
              const connStatus = cond?.status ?? 'Unknown';
              const connMsg = cond?.message;
              return (
                <Tr key={c.name}>
                  <Td className="font-medium text-ink"><TrackerName name={c.name} link={mayManage && c.type === 'externalTracker'} /></Td>
                  <Td>{bindingTarget(t, c)}</Td>
                  <Td className="text-14 text-ink-2">{t(`ticketing.direction.${direction(c.name, c.direction)}`, { defaultValue: c.direction })}</Td>
                  <Td className="text-14">
                    {!c.enabled ? (
                      <span className="text-ink-2">{t('ticketing.off')}</span>
                    ) : connStatus === 'True' ? (
                      t('ticketing.connected')
                    ) : connStatus === 'False' ? (
                      <span className="font-medium text-critical">{t('ticketing.notConnected', { reason: cond?.reason || t('ticketing.unknownReason') })}</span>
                    ) : (
                      <span className="text-ink-2">{t('ticketing.notChecked')}</span>
                    )}
                  </Td>
                  <Td className="whitespace-normal break-words py-1.5 text-14 text-ink-2">{note(c.name, connMsg)}</Td>
                </Tr>
              );
            })}
          </TBody>
        </Table></div>
      )}

      {hooks.length > 0 && (
        <section aria-labelledby="tracker-webhooks">
          <h2 id="tracker-webhooks" className="m-0 text-16 font-semibold">{t('ticketing.webhooks')}</h2>
          <p className="m-0 mt-1 max-w-[72ch] text-15 text-ink-2">{t('ticketing.webhooksHelp')}</p>
          <dl className="m-0 mt-2 text-15">
            {hooks.map((h) => (
              <div key={h.name} className="border-b border-rule py-2">
                <dt className="font-medium">{h.name}</dt>
                <dd className="m-0 break-all font-mono text-14 text-ink-2">{h.url}</dd>
                <dd className="m-0 mt-0.5 text-14 text-ink-2"><LastMessage s={states.get(h.name)} /></dd>
              </div>
            ))}
          </dl>
        </section>
      )}

      <ConnectorCatalogueDialog kindFilter="tracker" open={showCatalogue} onOpenChange={setShowCatalogue} />
    </div>
  );
}
