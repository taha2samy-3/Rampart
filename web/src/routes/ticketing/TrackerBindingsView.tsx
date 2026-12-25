import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { listConnectors, listTicketTrackers, qk, toProblem } from '@/api';
import type { ConnectorSummary, TicketTrackerItem } from '@/api/types';
import { Button, EmptyState, ProblemMessage, Spinner, Table, TBody, Td, Th, THead, Tr } from '@/components';
import { ConnectorCatalogueDialog } from '@/features/connectors/ConnectorCatalogueDialog';

/** The server says each connector's kind from its catalogue (docs/50), so a new tracker type appears here unasked. */
function isTrackerConnector(c: Pick<ConnectorSummary, 'kind'>): boolean {
  return c.kind === 'tracker';
}

function bindingTarget(c: ConnectorSummary): string {
  const ext = c.spec?.externalTracker as { trackerRef?: { scope?: string; namespace?: string; name?: string }; defaultProject?: string } | undefined;
  if (c.type === 'externalTracker' && ext?.trackerRef?.name) {
    const scope = ext.trackerRef.scope || 'cluster';
    const proj = ext.defaultProject ? ` · ${ext.defaultProject}` : '';
    return `${scope}/${ext.trackerRef.name}${proj}`;
  }
  return c.type;
}

function ticketTrackerTarget(tt: TicketTrackerItem): string {
  const scope = tt.spec.trackerRef.scope || 'cluster';
  const proj = tt.spec.defaultProject ? ` · ${tt.spec.defaultProject}` : '';
  return `${scope}/${tt.spec.trackerRef.name}${proj}`;
}

export function TrackerBindingsView() {
  const { t } = useTranslation();
  const [showCatalogue, setShowCatalogue] = useState(false);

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
        <Spinner size={16} /> Loading tracker bindings…
      </div>
    );
  }
  if (q.isError) {
    return <ProblemMessage problem={toProblem(q.error)} title="Failed to load tracker bindings" onRetry={() => void q.refetch()} className="mt-4" />;
  }
  if (ttQuery.isError) {
    return <ProblemMessage problem={toProblem(ttQuery.error)} title="Failed to load tracker bindings" onRetry={() => void ttQuery.refetch()} className="mt-4" />;
  }

  const ticketTrackers = ttQuery.data ?? [];
  const trackers = (q.data ?? []).filter(isTrackerConnector);
  const twoWay = trackers.filter((c) => c.webhook_url);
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
        <EmptyState title="No tracker bindings configured">
          Create a TicketTracker or tenant Connector referencing a registered external tracker container with ticketing rules (`onCritical`, project mapping).
        </EmptyState>
      ) : (
        <div className="overflow-x-auto"><Table aria-label="Tracker bindings table" className="min-w-[760px]">
          <THead>
            <Tr>
              <Th>Connector</Th>
              <Th>Container / Kind</Th>
              <Th>Direction</Th>
              <Th>Status</Th>
              <Th>Message</Th>
            </Tr>
          </THead>
          <TBody>
            {ticketTrackers.map((tt) => {
              const ready = tt.status?.conditions?.find((x) => x.type === 'Ready');
              const statusVal = ready?.status ?? 'Unknown';
              const msg = ready?.message || (statusVal === 'Unknown' ? 'Not checked yet' : '');
              return (
                <Tr key={`tt:${tt.namespace ?? ''}:${tt.name}`}>
                  <Td className="font-medium text-ink">{tt.name}</Td>
                  <Td className="font-mono text-14 text-ink-2">{ticketTrackerTarget(tt)}</Td>
                  <Td className="text-14 text-ink-2">TicketTracker</Td>
                  <Td className="text-14">
                    {statusVal === 'True' ? (
                      <span className="font-medium text-accent">Ready</span>
                    ) : statusVal === 'False' ? (
                      <span className="font-medium text-critical">Failed ({ready?.reason || 'Error'})</span>
                    ) : (
                      <span className="text-ink-2">Not checked yet</span>
                    )}
                  </Td>
                  <Td className="max-w-xs truncate text-14 text-ink-2" title={msg}>{msg}</Td>
                </Tr>
              );
            })}
            {trackers.map((c) => {
              const cond = c.status?.conditions?.find((x) => x.type === 'Connected');
              const connStatus = cond?.status ?? 'Unknown';
              const connMsg = cond?.message || (connStatus === 'Unknown' ? 'Not checked yet' : '');
              return (
                <Tr key={c.name}>
                  <Td className="font-medium text-ink">{c.name}</Td>
                  <Td className="font-mono text-14 text-ink-2">{bindingTarget(c)}</Td>
                  <Td className="text-14 text-ink-2">{c.direction}</Td>
                  <Td className="text-14">
                    {connStatus === 'True' ? (
                      <span className="font-medium text-accent">Connected</span>
                    ) : connStatus === 'False' ? (
                      <span className="font-medium text-critical">Failed ({cond?.reason || 'Error'})</span>
                    ) : (
                      <span className="text-ink-2">Not checked yet</span>
                    )}
                  </Td>
                  <Td className="max-w-xs truncate text-14 text-ink-2" title={connMsg}>{connMsg}</Td>
                </Tr>
              );
            })}
          </TBody>
        </Table></div>
      )}

      {twoWay.length > 0 && (
        <section aria-labelledby="tracker-webhooks">
          <h2 id="tracker-webhooks" className="m-0 text-16 font-semibold">{t('ticketing.webhooks')}</h2>
          <p className="m-0 mt-1 max-w-[72ch] text-15 text-ink-2">{t('ticketing.webhooksHelp')}</p>
          <dl className="m-0 mt-2 text-15">
            {twoWay.map((c) => (
              <div key={c.name} className="border-b border-rule py-2">
                <dt className="font-medium">{c.name}</dt>
                <dd className="m-0 break-all font-mono text-14 text-ink-2">{c.webhook_url}</dd>
              </div>
            ))}
          </dl>
        </section>
      )}

      <ConnectorCatalogueDialog kindFilter="tracker" open={showCatalogue} onOpenChange={setShowCatalogue} />
    </div>
  );
}
