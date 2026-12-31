import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { finding, mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

type Row = ReturnType<typeof finding>;
const row = (over: Record<string, unknown> = {}, i = 1): Row => {
  const r = finding(i);
  return { ...r, finding: { ...r.finding, ...over } } as Row;
};
const tabs = () => screen.getAllByRole('tab').map((x) => x.textContent);

// D252: the page of one finding is the details pane in tabs, with the same words.
describe('the page of one finding', () => {
  it('says what it is and what can be done, and keeps the open tab in the address', async () => {
    mockFetch({ loggedIn: true, findings: [row({ description: 'The query is built from a parameter.' })] });
    const { container, history } = renderApp('/findings/f-1');
    expect(await screen.findByRole('heading', { level: 1, name: 'Finding 1' })).toBeInTheDocument();
    expect(screen.getByTestId('finding-status-line')).toHaveTextContent(/^500High.*Open, severity high/);
    expect(screen.getByText('The query is built from a parameter.')).toBeInTheDocument();
    expect(await screen.findByRole('button', { name: 'Change state' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Request risk acceptance' })).toBeInTheDocument();
    expect(tabs()).toEqual(['Summary', 'Evidence', 'Risk score', 'Compliance', 'Timeline', 'Raw JSON']);
    expect(await axe(container)).toHaveNoViolations();

    await userEvent.click(screen.getByRole('tab', { name: 'Risk score' }));
    expect(await screen.findByRole('heading', { name: 'Why this score' })).toBeInTheDocument();
    expect(history.location.search).toBe('?tab=risk');
    await userEvent.click(screen.getByRole('tab', { name: 'Summary' }));
    await waitFor(() => expect(history.location.search).toBe(''));
  });

  it('shows the vulnerability only for a finding that has one or is about a package', async () => {
    mockFetch({ loggedIn: true, findings: [row({ vulnerability_id: 'CVE-2021-44228' })], vuln: { record: { id: 'CVE-2021-44228', aliases: [], cwes: [], kev: false, kev_ransomware: false, links: [], summary: 'Log4Shell' } } });
    renderApp('/findings/f-1?tab=vulnerability');
    expect(await screen.findByText('Log4Shell')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Full page' })).toHaveAttribute('href', '/vulnerabilities/CVE-2021-44228');
  });

  it('opens the summary for a tab that this finding or the page does not have', async () => {
    mockFetch({ loggedIn: true, findings: [row()] });
    renderApp('/findings/f-1?tab=vulnerability');
    expect(await screen.findByRole('tab', { name: 'Summary' })).toHaveAttribute('aria-selected', 'true');
  });

  it('says why no control is listed: none is hit, or the finding is closed', async () => {
    mockFetch({ loggedIn: true, findings: [row(), row({ state: 'fixed' }, 2)] });
    const first = renderApp('/findings/f-1?tab=compliance');
    expect(await screen.findByText('This finding counts against no control of the frameworks that are on.')).toBeInTheDocument();
    first.unmount();
    renderApp('/findings/f-2?tab=compliance');
    expect(await screen.findByText(/closed, decided or accepted counts against no control/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Request risk acceptance' })).toBeNull(); // nothing left to accept
  });

  it('tells every event in words, and one without words by its type', async () => {
    const at = '2026-12-01T00:00:00Z';
    mockFetch({ loggedIn: true, findings: [row()], events: [
      { id: 'e1', at, actor: 'user:sara@acme.example', type: 'owner_changed', from: '', to: 'omar@acme.example' },
      { id: 'e2', at, actor: 'system:policy', type: 'ticket_created', note: 'SEC-12' },
      { id: 'e3', at, actor: 'system:sla', type: 'sla_breached' },
      { id: 'e4', at, actor: 'user:sara@acme.example', type: 'something_new' },
    ] });
    renderApp('/findings/f-1?tab=timeline');
    const list = (await screen.findByText('sara@acme.example assigned it to omar@acme.example')).closest('ol')!;
    expect(within(list).getByText('A ticket was opened')).toBeInTheDocument();
    expect(within(list).getByText('The deadline passed')).toBeInTheDocument();
    expect(within(list).getByText('sara@acme.example: something new')).toBeInTheDocument();
  });

  // D290: a real run showed a finding with a ticket, and its page said nothing about it.
  const ticket = { id: 't-1', connector: 'jira-dc', external_ref: 'SEC-4', url: 'https://jira.example.com/browse/SEC-4', state: 'open', finding_count: 1, created_at: '2026-12-31T10:00:00Z', updated_at: '2026-12-31T10:00:00Z' };
  const ticketsIn = async () => within((await screen.findByRole('heading', { name: /^Tickets?$/ })).closest('section')!);

  it('links to its ticket and says how it stands there', async () => {
    mockFetch({ loggedIn: true, findings: [row()], findingTickets: { tickets: [{ ...ticket, seen: 'doing', seen_status: 'In Review', assignee: 'Robin' }] } });
    const { container } = renderApp('/findings/f-1');
    const its = await ticketsIn();
    expect(its.getByRole('link', { name: 'SEC-4' })).toHaveAttribute('href', ticket.url);
    expect(its.getByText('in jira-dc')).toBeInTheDocument();
    expect(its.getByText('Open')).toBeInTheDocument();
    expect(its.getByText('In Review')).toBeInTheDocument();
    expect(its.getByText('Robin has it')).toBeInTheDocument();
    expect(its.queryByText(/being opened/)).toBeNull();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('shows every ticket it had, and links to no address that is not one of the web', async () => {
    mockFetch({ loggedIn: true, findings: [row()], findingTickets: { tickets: [{ ...ticket, url: 'javascript:alert(1)' }, { ...ticket, id: 't-2', external_ref: 'acme/security#1', connector: 'github', state: 'closed', seen: 'done', seen_status: 'Closed', seen_reason: 'fixed', seen_by: 'Sam' }] } });
    renderApp('/findings/f-1');
    const its = await ticketsIn();
    expect(its.getByRole('heading', { name: 'Tickets' })).toBeInTheDocument();
    expect(its.getAllByRole('listitem')).toHaveLength(2);
    expect(its.queryByRole('link', { name: 'SEC-4' })).toBeNull();
    expect(its.getByText('Not read yet')).toBeInTheDocument();
    expect(its.getByText('By Sam')).toBeInTheDocument();
  });

  it('says that a ticket is on its way, or why it could not be opened', async () => {
    const waiting = { finding_id: 'f-1', status: 'reserved', attempts: 0, next_attempt_at: '2026-12-31T10:00:00Z', updated_at: '2026-12-31T10:00:00Z' };
    mockFetch({ loggedIn: true, findings: [row()], findingTickets: { tickets: [], waiting } });
    const first = renderApp('/findings/f-1');
    const its = await ticketsIn();
    expect(its.getByText('A ticket is being opened.')).toBeInTheDocument();
    expect(its.getByRole('link', { name: 'All tickets' })).toHaveAttribute('href', '/ticketing?tab=queue');
    first.unmount();

    mockFetch({ loggedIn: true, findings: [row()], findingTickets: { tickets: [], waiting: { ...waiting, status: 'failed', last_error: 'project SEC does not exist' } } });
    renderApp('/findings/f-1');
    const failed = await ticketsIn();
    expect(failed.getByText('The ticket could not be opened.')).toBeInTheDocument();
    expect(failed.getByText('project SEC does not exist')).toBeInTheDocument();
  });

  it('has no heading for a finding without a ticket, and says when they could not be read', async () => {
    mockFetch({ loggedIn: true, findings: [row()] });
    const first = renderApp('/findings/f-1');
    expect(await screen.findByRole('heading', { name: 'Reported by' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: /^Tickets?$/ })).toBeNull();
    first.unmount();

    mockFetch({ loggedIn: true, findings: [row()], findingTickets: 'error' });
    renderApp('/findings/f-1');
    expect(await screen.findByText('The tickets could not be loaded')).toBeInTheDocument();
    expect(screen.getByRole('heading', { level: 1, name: 'Finding 1' })).toBeInTheDocument(); // the rest of the page is there
  });

  // D291: the policy leaves a finding out, and a person wants its ticket all the same.
  const asks = (calls: ReturnType<typeof mockFetch>) => calls.filter((c) => c.method === 'POST' && c.url.startsWith('/api/v1/tickets')).map((c) => JSON.parse(c.body ?? 'null') as unknown);

  it('opens a ticket for a finding that has none, and says why it had none', async () => {
    const calls = mockFetch({ loggedIn: true, findings: [row()], findingTickets: { tickets: [], connection: 'jira-dc', before: true } });
    const { container } = renderApp('/findings/f-1');
    const its = await ticketsIn();
    expect(its.getByRole('heading', { name: 'Ticket' })).toBeInTheDocument();
    expect(its.getByText('It was open before jira-dc was connected, so it has no ticket.')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
    await userEvent.click(its.getByRole('button', { name: 'Open a ticket' }));
    expect(await screen.findByText('A ticket is being opened.')).toBeInTheDocument();
    expect(asks(calls)).toEqual([{ ids: ['f-1'] }]);
    expect(screen.queryByRole('button', { name: 'Open a ticket' })).toBeNull();
  });

  it('asks again for a ticket that failed or is gone', async () => {
    const waiting = { finding_id: 'f-1', status: 'failed', attempts: 8, last_error: 'project SEC does not exist', next_attempt_at: '2026-12-31T10:00:00Z', updated_at: '2026-12-31T10:00:00Z' };
    const calls = mockFetch({ loggedIn: true, findings: [row()], findingTickets: { tickets: [], waiting, connection: 'jira-dc' } });
    const first = renderApp('/findings/f-1');
    await userEvent.click((await ticketsIn()).getByRole('button', { name: 'Try again' }));
    expect(await screen.findByText('A ticket is being opened.')).toBeInTheDocument();
    expect(asks(calls)).toHaveLength(1);
    first.unmount();

    mockFetch({ loggedIn: true, findings: [row()], findingTickets: { tickets: [{ ...ticket, state: 'missing' }], connection: 'jira-dc' } });
    renderApp('/findings/f-1');
    const its = await ticketsIn();
    expect(its.getByText('Its ticket is not in the tracker any more.')).toBeInTheDocument();
    expect(its.getByRole('button', { name: 'Open a ticket' })).toBeEnabled();
  });

  it.each<[string, Parameters<typeof mockFetch>[0]]>([
    ['the tenant uses no tracker', { findings: [row()], findingTickets: { tickets: [] } }],
    ['it has a ticket', { findings: [row()], findingTickets: { tickets: [ticket], connection: 'jira-dc' } }],
    ['the caller may only read', { role: 'viewer', findings: [row()], findingTickets: { tickets: [], connection: 'jira-dc' } }],
    ['it is fixed', { findings: [{ ...row(), finding: { ...row().finding, state: 'fixed' } }], findingTickets: { tickets: [], connection: 'jira-dc' } }],
  ])('offers no ticket when %s', async (_, sc) => {
    mockFetch({ loggedIn: true, ...sc });
    renderApp('/findings/f-1');
    expect(await screen.findByRole('heading', { name: 'Reported by' })).toBeInTheDocument();
    await waitFor(() => expect(screen.queryAllByLabelText('Loading')).toHaveLength(0));
    expect(screen.queryByRole('button', { name: 'Open a ticket' })).toBeNull();
  });

  it('says why a ticket was not asked for', async () => {
    mockFetch({ loggedIn: true, findings: [row()], findingTickets: { tickets: [], connection: 'jira-dc' }, askTickets: { status: 409, title: 'This tenant uses no tracker' } });
    const first = renderApp('/findings/f-1');
    await userEvent.click((await ticketsIn()).getByRole('button', { name: 'Open a ticket' }));
    expect(await screen.findByText('The ticket could not be asked for')).toBeInTheDocument();
    first.unmount();

    mockFetch({ loggedIn: true, findings: [row()], findingTickets: { tickets: [], connection: 'jira-dc' }, askTickets: { asked: 0, failed: [{ id: 'f-1', error: 'your role does not allow this on its application' }] } });
    renderApp('/findings/f-1');
    await userEvent.click((await ticketsIn()).getByRole('button', { name: 'Open a ticket' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('your role does not allow this');
  });

  it('gives a viewer no buttons, and copies the raw record', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', findings: [row()] });
    const user = userEvent.setup();
    const { container } = renderApp('/findings/f-1?tab=raw');
    await user.click(await screen.findByRole('button', { name: 'Copy' }));
    expect(JSON.parse(await navigator.clipboard.readText())).toMatchObject({ finding: { id: 'f-1' } });
    expect(screen.queryByRole('button', { name: 'Change state' })).toBeNull();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('says that it could not be loaded, and offers to try again', async () => {
    mockFetch({ loggedIn: true, sources: 'error' });
    renderApp('/findings/f-1');
    expect(await screen.findByText('The finding could not be loaded.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'All findings' })).toHaveAttribute('href', '/findings');
  });
});
