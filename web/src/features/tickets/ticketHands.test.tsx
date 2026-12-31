import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { finding, mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const at = '2026-12-31T10:00:00Z';
const ticket = { id: 't-1', connector: 'jira-dc', external_ref: 'SEC-4', url: 'https://jira.example.com/browse/SEC-4', state: 'open', finding_count: 1, created_at: at, updated_at: at, seen: 'doing', seen_status: 'In Review', assignee: 'Robin', can_assign: true };
const row = (over: Record<string, unknown> = {}) => {
  const r = finding(1);
  return { ...r, finding: { ...r.finding, ...over } } as typeof r;
};
const page = async (sc: Parameters<typeof mockFetch>[0]) => {
  const calls = mockFetch({ loggedIn: true, findings: [row({ owner: 'mona@acme.example' })], findingTickets: { tickets: [ticket], connection: 'jira-dc', can_link: true }, ...sc });
  const view = renderApp('/findings/f-1');
  await screen.findByRole('heading', { name: /^Tickets?$/ });
  return { ...view, sent: () => calls.filter((c) => c.method === 'POST' && c.url.startsWith('/api/v1/tickets/')).map((c) => [c.url, JSON.parse(c.body ?? 'null') as unknown]) };
};
const open = async (button: string) => {
  await userEvent.click(await screen.findByRole('button', { name: button }));
  return within(await screen.findByRole('dialog'));
};

// D292: work on a ticket without leaving Rampart.
describe('the ticket of a finding, from Rampart', () => {
  it('sends a comment, and none that is empty', async () => {
    const { sent, container } = await page({});
    expect(await axe(container)).toHaveNoViolations();
    const d = await open('Comment on SEC-4');
    expect(await axe(screen.getByRole('dialog'))).toHaveNoViolations();
    expect(d.getByRole('button', { name: 'Send comment' })).toBeDisabled();
    await userEvent.type(d.getByLabelText('Comment'), '   ');
    expect(d.getByRole('button', { name: 'Send comment' })).toBeDisabled();
    await userEvent.type(d.getByLabelText('Comment'), 'Fixed in 1.2 ');
    await userEvent.click(d.getByRole('button', { name: 'Send comment' }));
    expect(await screen.findByText('Comment sent to SEC-4')).toBeInTheDocument();
    expect(sent()).toEqual([['/api/v1/tickets/t-1/comment', { text: 'Fixed in 1.2' }]]);
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('keeps what was written when the tracker refuses it', async () => {
    await page({ ticketHand: { status: 502, title: 'jira returned 403' } });
    const d = await open('Comment on SEC-4');
    await userEvent.type(d.getByLabelText('Comment'), 'Look here');
    await userEvent.click(d.getByRole('button', { name: 'Send comment' }));
    expect(await d.findByText('The comment was not sent')).toBeInTheDocument();
    expect(d.getByLabelText('Comment')).toHaveValue('Look here');
  });

  it('gives it to the owner of the finding, to somebody else, or to nobody', async () => {
    const { sent } = await page({ ticketHand: { name: 'Mona L.' } });
    let d = await open('Assign SEC-4');
    expect(await axe(screen.getByRole('dialog'))).toHaveNoViolations();
    expect(d.getByLabelText('E-mail of a member')).toHaveValue('mona@acme.example');
    await userEvent.click(d.getByRole('button', { name: 'Assign' }));
    expect(await screen.findByText('Mona L. has SEC-4 now')).toBeInTheDocument();

    d = await open('Assign SEC-4');
    await userEvent.clear(d.getByLabelText('E-mail of a member'));
    expect(d.getByRole('button', { name: 'Assign' })).toBeDisabled(); // an empty field is not "nobody"
    await userEvent.click(d.getByRole('button', { name: 'Assign to nobody' }));
    expect(await screen.findByText('Nobody has SEC-4 now')).toBeInTheDocument();
    expect(sent()).toEqual([['/api/v1/tickets/t-1/assign', { email: 'mona@acme.example' }], ['/api/v1/tickets/t-1/assign', { email: '' }]]);
  });

  it('says why it was not assigned, and offers "nobody" also when Rampart does not know who has it', async () => {
    await page({ findingTickets: { tickets: [{ ...ticket, assignee: '' }], connection: 'jira-dc', can_link: true }, ticketHand: { status: 422, title: 'Nobody there has this address.' } });
    const d = await open('Assign SEC-4');
    expect(d.getByRole('button', { name: 'Assign to nobody' })).toBeEnabled();
    await userEvent.click(d.getByRole('button', { name: 'Assign' }));
    expect(await d.findByText('The ticket was not assigned')).toBeInTheDocument();
    expect(d.getByText(/Nobody there has this address/)).toBeInTheDocument();
  });

  it('takes the finding off its ticket only after it was confirmed', async () => {
    const { sent } = await page({});
    let d = await open('Unlink SEC-4');
    expect(await axe(screen.getByRole('dialog'))).toHaveNoViolations();
    await userEvent.click(d.getByRole('button', { name: 'Cancel' }));
    expect(sent()).toEqual([]);
    d = await open('Unlink SEC-4');
    await userEvent.click(d.getByRole('button', { name: 'Unlink' }));
    expect(await screen.findByText('Unlinked from SEC-4')).toBeInTheDocument();
    expect(sent()).toEqual([['/api/v1/tickets/t-1/unlink', { finding: 'f-1' }]]);
  });

  it('works on the ticket of a fixed finding too, and offers nothing to a reader; one that is gone can only be taken off', async () => {
    const fixed = await page({ findings: [row({ state: 'fixed' })] });
    expect(await screen.findByRole('button', { name: 'Comment on SEC-4' })).toBeInTheDocument();
    fixed.unmount();
    const reader = await page({ role: 'viewer' });
    await waitFor(() => expect(screen.queryAllByLabelText('Loading')).toHaveLength(0));
    expect(screen.queryByRole('button', { name: 'Comment on SEC-4' })).toBeNull();
    reader.unmount();
    const { sent } = await page({ findingTickets: { tickets: [{ ...ticket, state: 'missing' }], connection: 'jira-dc', can_link: true } });
    expect(await screen.findByRole('button', { name: 'Link a ticket' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Comment on SEC-4' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Assign SEC-4' })).toBeNull();
    const d = await open('Unlink SEC-4');
    await userEvent.click(d.getByRole('button', { name: 'Unlink' }));
    expect(await screen.findByText('Unlinked from SEC-4')).toBeInTheDocument();
    expect(sent()).toEqual([['/api/v1/tickets/t-1/unlink', { finding: 'f-1' }]]);
  });

  it('offers only what the tracker can do', async () => {
    const other = { ...ticket, id: 't-2', external_ref: 'NEW-1', can_assign: true };
    const has = await page({ findingTickets: { tickets: [{ ...ticket, can_assign: false }, other], connection: 'new' } });
    expect(await screen.findByRole('button', { name: 'Comment on SEC-4' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Assign SEC-4' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Assign NEW-1' })).toBeInTheDocument(); // each ticket by its own tracker
    has.unmount();
    await page({ findingTickets: { tickets: [], connection: 'jira-dc' } });
    expect(await screen.findByRole('button', { name: 'Open a ticket' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Link a ticket' })).toBeNull();
  });

  it('offers no link for many findings when the tracker cannot find a ticket', async () => {
    mockFetch({ loggedIn: true, findings: [finding(1)], trackerStates: [
      { connector: 'yaml', active: true, held: 0, before: 0, health: { state: 'working' } },
      { connector: 'old', active: false, can_find: true, held: 0, before: 0, health: { state: 'working' } },
    ] });
    renderApp('/findings');
    await userEvent.click(await within(await screen.findByRole('grid')).findByRole('checkbox', { name: 'Select Finding 1' }));
    expect(await screen.findByRole('button', { name: 'Open tickets' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Link a ticket' })).toBeNull();
  });

  it('links a ticket that is there, and still says what became of it when the finding shows it', async () => {
    const { sent } = await page({ findingTickets: { tickets: [], connection: 'jira-dc', can_link: true }, ticketHand: { title: 'Old work', ticket: { ...ticket, external_ref: 'SEC-9' }, not_told: 'jira returned 403' } });
    const d = await open('Link a ticket');
    expect(await axe(screen.getByRole('dialog', { name: 'Link a ticket to 1 finding' }))).toHaveNoViolations();
    expect(d.getByRole('button', { name: 'Link it' })).toBeDisabled();
    await userEvent.type(d.getByLabelText('Ticket'), ' https://jira.example.com/browse/SEC-9 ');
    await userEvent.click(d.getByRole('button', { name: 'Link it' }));
    const said = await d.findByRole('status');
    expect(said).toHaveTextContent('1 finding is linked to SEC-9.');
    expect(said).toHaveTextContent('Old work');
    expect(said).toHaveTextContent('The comment on the ticket could not be written: jira returned 403');
    expect(sent()).toEqual([['/api/v1/tickets/link', { ticket: 'https://jira.example.com/browse/SEC-9', ids: ['f-1'] }]]);
    expect(await screen.findByRole('button', { name: 'Comment on SEC-9', hidden: true })).toBeInTheDocument(); // the page under it shows the ticket
    expect(d.getByRole('status')).toBeInTheDocument();
    await userEvent.click(d.getByRole('button', { name: 'Done' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Link a ticket' })).toBeNull();
  });

  it('says why a ticket was not linked, and lets it be typed again', async () => {
    await page({ findingTickets: { tickets: [], connection: 'jira-dc', can_link: true }, ticketHand: { status: 404, title: 'OPS is not a project of this connection' } });
    const d = await open('Link a ticket');
    await userEvent.type(d.getByLabelText('Ticket'), 'OPS-1');
    await userEvent.click(d.getByRole('button', { name: 'Link it' }));
    expect(await d.findByText('The ticket was not linked')).toBeInTheDocument();
    expect(d.getByText(/OPS is not a project/)).toBeInTheDocument();
    expect(d.queryByText(/Check the address/)).toBeNull(); // the words for a page that is not there
    expect(d.getByLabelText('Ticket')).toHaveValue('OPS-1');
  });

  it('links one ticket to many findings, or to what a filter matches', async () => {
    const working = { connector: 'jira-dc', active: true, can_find: true, held: 0, before: 0, health: { state: 'working' as const } };
    const calls = mockFetch({ loggedIn: true, findings: [finding(1), finding(2), finding(3)], trackerStates: [working],
      ticketHand: { matched: 3, linked: 1, has_ticket: 1, failed: [{ id: 'f-9-0000-0000', error: 'finding not found' }], ticket } });
    renderApp('/findings?q=severity%3Ahigh');
    const grid = await screen.findByRole('grid');
    await userEvent.click(await within(grid).findByRole('checkbox', { name: 'Select Finding 1' }));
    await userEvent.click(within(grid).getByRole('checkbox', { name: 'Select Finding 2' }));
    const link = async (name: string) => {
      const d = await open('Link a ticket');
      expect(screen.getByRole('dialog', { name })).toBeInTheDocument();
      await userEvent.type(d.getByLabelText('Ticket'), 'SEC-4');
      await userEvent.click(d.getByRole('button', { name: 'Link it' }));
      return d;
    };
    const d = await link('Link one ticket to 2 findings');
    const said = await d.findByRole('status');
    expect(said).toHaveTextContent('1 finding is linked to SEC-4.');
    expect(said).toHaveTextContent('1 has a ticket already.');
    expect(within(d.getByRole('region', { name: 'Not linked' })).getByText(/finding not found/)).toBeInTheDocument();
    await userEvent.click(d.getByRole('button', { name: 'Done' }));
    expect(screen.queryByText('2 selected')).toBeNull();

    await userEvent.click(within(grid).getByRole('checkbox', { name: 'Select Finding 1' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Select all 3 matching' }));
    await (await link('Link one ticket to every finding that matches the filter')).findByRole('status');
    const bodies = calls.filter((c) => c.url === '/api/v1/tickets/link').map((c) => JSON.parse(c.body!) as unknown);
    expect(bodies).toEqual([{ ticket: 'SEC-4', ids: ['f-1', 'f-2'] }, { ticket: 'SEC-4', q: 'severity:high' }]);
  });
});
