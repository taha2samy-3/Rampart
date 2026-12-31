import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

function renderAppWithTicketTrackers() {
  mockFetch({
    loggedIn: true,
    role: 'admin',
    ticketTrackers: [
      {
        id: 'tt-1',
        namespace: 'acme-ns',
        name: 'jira-crd-binding',
        enabled: true,
        spec: {
          trackerRef: { scope: 'cluster', name: 'jira-container' },
          defaultProject: 'SEC',
          ticketing: { onCritical: true, minBand: 'high', maxPerHour: 20 },
        },
        status: { conditions: [{ type: 'Ready', status: 'True', reason: 'Reconciled', message: 'bound to cluster/jira-container' }] },
      },
    ],
  });
  return renderApp('/ticketing?tab=bindings');
}

describe('ticketing route and containerized trackers', () => {
  it('renders a standalone Ticketing link in the main sidebar navigation', async () => {
    mockFetch({ loggedIn: true, role: 'admin' });
    renderApp('/ticketing');

    const nav = await screen.findByRole('navigation');
    expect(within(nav).getByRole('link', { name: 'Ticketing' })).toHaveAttribute('href', '/ticketing');
    expect(await screen.findByRole('heading', { level: 1, name: 'Ticketing' })).toBeInTheDocument();
  });

  it('lists tracker containers, runs a probe, and displays declared secrets cleanly', async () => {
    const calls = mockFetch({ loggedIn: true, role: 'admin' });
    const { container } = renderApp('/ticketing');

    const table = await screen.findByRole('table', { name: 'Trackers' });
    expect(within(table).getByText('jira-tracker')).toBeInTheDocument();
    expect(within(table).getByText('jira-tracker.tools.svc.cluster.local:50051')).toBeInTheDocument();
    expect(within(table).getByText('Ready')).toBeInTheDocument();

    // Nothing is picked until somebody picks it
    expect(screen.queryByRole('button', { name: 'Test connection' })).toBeNull();
    await userEvent.click(within(table).getByRole('button', { name: /jira-tracker/ }));
    await userEvent.click(screen.getByRole('button', { name: 'Test connection' }));
    expect(await screen.findByText(/Serving: Jira Container/)).toBeInTheDocument();
    expect(screen.getByText(/token \(required\)/)).toBeInTheDocument();
    expect(calls.some((c) => c.method === 'POST' && c.url.includes('/api/v1/trackers/test'))).toBe(true);
    expect(await axe(container)).toHaveNoViolations();
  });

  it('lists tracker bindings and validates tracker connector resources in the Connections tab', async () => {
    mockFetch({ loggedIn: true, role: 'admin' });
    const { container } = renderApp('/ticketing?tab=bindings');

    const table = await screen.findByRole('table', { name: 'Connections to trackers' });
    expect(within(table).getByText('jira-container-binding')).toBeInTheDocument();
    expect(within(table).getByText('jira-sec')).toBeInTheDocument();
    expect(within(table).queryByText('slack-appsec')).toBeNull();

    await userEvent.click(screen.getByRole('button', { name: 'Add a connection' }));
    const catalogue = await screen.findByRole('dialog', { name: 'Connector catalogue' });
    expect(within(catalogue).getByText('External tracker container')).toBeInTheDocument();
    expect(within(catalogue).queryByText('Slack')).toBeNull();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('shows where a two-way tracker sends its changes, and nothing for one that only sends (D249)', async () => {
    const one = (name: string, webhook_url?: string) => ({ name, type: 'externalTracker', kind: 'tracker', direction: webhook_url ? 'bidirectional' : 'outbound', enabled: true, status: { conditions: [] }, webhook_url });
    mockFetch({ loggedIn: true, role: 'admin', connectors: [one('two-way', 'https://rampart.example.com/hooks/tool/1'), one('one-way')] });
    renderApp('/ticketing?tab=bindings');
    expect(await screen.findByText('https://rampart.example.com/hooks/tool/1')).toBeInTheDocument();
    const list = screen.getByRole('region', { name: 'Webhook addresses' });
    expect(within(list).getByText('two-way')).toBeInTheDocument();
    expect(within(list).queryByText('one-way')).toBeNull();
    expect(screen.getByText('one-way')).toBeInTheDocument();
  });

  // docs/50: the server says each connector's kind; a tracker type this page has never heard of is still listed,
  // and a notifier is not, whatever its type is called.
  it('lists bindings by the kind the server sends, not by a list of type names', async () => {
    mockFetch({
      loggedIn: true, role: 'admin',
      connectors: [
        { name: 'boards-sec', type: 'someNewTracker', kind: 'tracker', direction: 'outbound', enabled: true, managed_by: 'resource', status: { conditions: [] } },
        { name: 'jira-like-notifier', type: 'jira', kind: 'notifier', direction: 'outbound', enabled: true, managed_by: 'resource', status: { conditions: [] } },
      ],
    });
    renderApp('/ticketing?tab=bindings');
    const table = await screen.findByRole('table', { name: 'Connections to trackers' });
    expect(within(table).getByText('boards-sec')).toBeInTheDocument();
    expect(within(table).queryByText('jira-like-notifier')).toBeNull();
  });

  it('lists TicketTracker CRD bindings alongside connector bindings', async () => {
    const { container } = renderAppWithTicketTrackers();
    const table = await screen.findByRole('table', { name: 'Connections to trackers' });
    expect(within(table).getByText('jira-crd-binding')).toBeInTheDocument();
    expect(within(table).getByText('jira-container, project SEC')).toBeInTheDocument();
    expect(within(table).getByText('To the tracker')).toBeInTheDocument();
    expect(within(table).getByText('Ready')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('says that a connection is switched off, whatever its last check said', async () => {
    const ready = { conditions: [{ type: 'Ready', status: 'True' }, { type: 'Connected', status: 'True' }] };
    mockFetch({
      loggedIn: true, role: 'admin',
      ticketTrackers: [{ id: '1', name: 'off-1', enabled: false, spec: { trackerRef: { name: 'jira' } }, status: ready }, { id: '2', name: 'on-1', enabled: true, spec: { trackerRef: { name: 'jira' } }, status: ready }],
      connectors: [{ name: 'off-2', type: 'externalTracker', kind: 'tracker', direction: 'outbound', enabled: false, status: ready }, { name: 'on-2', type: 'externalTracker', kind: 'tracker', direction: 'outbound', enabled: true, status: ready }],
    });
    renderApp('/ticketing?tab=bindings');
    const table = await screen.findByRole('table', { name: 'Connections to trackers' });
    const row = (name: string) => within(table).getByText(name).closest('tr')!;
    for (const n of ['off-1', 'off-2']) expect(row(n)).toHaveTextContent('Switched off');
    expect(row('off-1')).not.toHaveTextContent('Ready');
    expect(row('on-1')).toHaveTextContent('Ready');
    expect(row('on-2')).toHaveTextContent('Connected');
  });

  it('no longer claims live updates for the ticket queue', async () => {
    mockFetch({ loggedIn: true, role: 'admin' });
    renderApp('/ticketing?tab=queue');
    await screen.findByRole('table', { name: 'Tickets waiting to be opened' });
    expect(screen.queryByText(/Live updates/)).toBeNull();
  });

  it('shows opened tickets and pending outbox items in the Tickets tab', async () => {
    mockFetch({ loggedIn: true, role: 'admin' });
    const { container } = renderApp('/ticketing?tab=queue');

    const outbox = await screen.findByRole('table', { name: 'Tickets waiting to be opened' });
    expect(within(outbox).getByText('SQL Injection in /checkout')).toBeInTheDocument();
    expect(within(outbox).getByText('Being opened')).toBeInTheDocument();

    const opened = await screen.findByRole('table', { name: 'Tickets opened' });
    expect(within(opened).getByText('SEC-104')).toBeInTheDocument();
    expect(within(opened).getByText('jira-container-binding')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('allows an admin to retry a failed outbox item and hides Retry from viewers', async () => {
    const outbox = [
      { finding_id: 'f-fail', finding_title: 'SSRF in webhook', severity: 'critical', status: 'failed', attempts: 5, next_attempt_at: '2026-11-20T10:05:00Z', last_error: '502 bad gateway', updated_at: '2026-11-20T10:00:00Z' },
      { finding_id: 'f-res', finding_title: 'Open redirect', severity: 'high', status: 'reserved', attempts: 1, next_attempt_at: '2026-11-20T10:05:00Z', updated_at: '2026-11-20T10:00:00Z' },
    ];
    const calls = mockFetch({ loggedIn: true, role: 'admin', ticketOutbox: outbox });
    const { container } = renderApp('/ticketing?tab=queue');

    const table = await screen.findByRole('table', { name: 'Tickets waiting to be opened' });
    const retryButtons = within(table).getAllByRole('button', { name: 'Try again' });
    expect(retryButtons).toHaveLength(1);

    await userEvent.click(retryButtons[0]!);
    expect(calls.some((c) => c.method === 'POST' && c.url === '/api/v1/tickets/f-fail/retry')).toBe(true);
    expect(await within(table).findByText('0')).toBeInTheDocument();
    expect(within(table).queryByRole('button', { name: 'Try again' })).toBeNull();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('does not offer Retry to a viewer', async () => {
    mockFetch({
      loggedIn: true,
      role: 'viewer',
      ticketOutbox: [
        { finding_id: 'f-fail', finding_title: 'SSRF in webhook', severity: 'critical', status: 'failed', attempts: 5, next_attempt_at: '2026-11-20T10:05:00Z', last_error: '502 bad gateway', updated_at: '2026-11-20T10:00:00Z' },
      ],
    });
    renderApp('/ticketing?tab=queue');
    const table = await screen.findByRole('table', { name: 'Tickets waiting to be opened' });
    expect(within(table).getByText('Failed')).toBeInTheDocument();
    expect(within(table).queryByRole('button', { name: 'Try again' })).toBeNull();
  });
});
