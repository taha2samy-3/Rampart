import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { acceptance, app, finding, findingGroup, mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe('workflow route', () => {
  it('renders acceptances tab when empty', async () => {
    mockFetch({ loggedIn: true, acceptances: [] });
    renderApp('/workflow');
    expect(await screen.findByText('No risk acceptances')).toBeInTheDocument();
  });

  it('renders acceptances tab with data', async () => {
    mockFetch({ loggedIn: true, acceptances: [acceptance(1)] });
    renderApp('/workflow');
    expect(await screen.findByText(/The service 1 is internal/)).toBeInTheDocument();
  });

  it('renders held closes tab', async () => {
    mockFetch({ loggedIn: true, heldCloses: [] });
    renderApp('/workflow?tab=held_closes');
    expect(await screen.findByText('Nothing is held')).toBeInTheDocument();
  });

  it('renders groups tab', async () => {
    mockFetch({ loggedIn: true, groups: [] });
    renderApp('/workflow?tab=groups');
    expect(await screen.findByText('No finding groups yet')).toBeInTheDocument();
  });

  const OMAR = { owner: 'user:omar@acme.example', requester: 'user:omar@acme.example' }; // someone other than who is signed in
  const detail = async () => within(await screen.findByRole('article', { name: 'Risk acceptance details' }));

  it('says that a request comes from an exception, and leaves it to a maintainer of the tenant (D231)', async () => {
    const acceptances = [acceptance(1, { ...OMAR, exception_ref: 'acme/vpn', finding_ids: ['f-1', 'f-2'] })];
    mockFetch({ loggedIn: true, role: 'viewer', access: { shop: 'maintainer' }, acceptances });
    renderApp('/workflow?sel=acc-1');
    const d = await detail();
    expect(d.getByText(/It comes from the exception acme\/vpn\. Once approved, it also takes new findings/)).toBeInTheDocument();
    expect(d.getByRole('link', { name: 'See the condition' })).toHaveAttribute('href', '/policies');
    expect(d.getByRole('link', { name: 'Show the findings' })).toHaveAttribute('href', '/findings?q=acceptance%3Aacc-1');
    expect(screen.getByText(/exception acme\/vpn$/)).toBeInTheDocument();
    expect(d.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
    expect(d.queryByRole('button', { name: 'Withdraw' })).not.toBeInTheDocument();
  });

  it('offers a request of a person to a maintainer of an application, and one of an exception to one of the tenant', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', access: { shop: 'maintainer' }, acceptances: [acceptance(1, OMAR)] });
    const first = renderApp('/workflow?sel=acc-1');
    expect(await (await detail()).findByRole('button', { name: 'Approve' })).toBeInTheDocument();
    first.unmount();
    mockFetch({ loggedIn: true, role: 'maintainer', acceptances: [acceptance(1, { ...OMAR, exception_ref: 'acme/vpn' })] });
    renderApp('/workflow?sel=acc-1');
    expect(await (await detail()).findByRole('button', { name: 'Approve' })).toBeInTheDocument();
  });

  it('does not offer the approval to the owner of the exception, however their e-mail is written', async () => {
    mockFetch({ loggedIn: true, role: 'admin', acceptances: [acceptance(1, { exception_ref: 'acme/vpn', requester: 'user:SARA@acme.example' })] });
    renderApp('/workflow?sel=acc-1');
    const d = await detail();
    expect(await d.findByRole('button', { name: 'Withdraw' })).toBeInTheDocument();
    expect(d.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument();
  });

  it('does not link an unsafe group ticket URL and keeps https links', async () => {
    mockFetch({
      loggedIn: true,
      groups: [
        findingGroup(1, { id: 'grp-bad', ticket: { status: 'done', external_ref: 'GRP-1', url: 'javascript:alert(1)' } as never }),
        findingGroup(2, { id: 'grp-ok', ticket: { status: 'done', external_ref: 'GRP-2', url: 'https://jira.example.com/browse/GRP-2' } as never }),
      ],
    });
    const first = renderApp('/workflow?tab=groups&sel=grp-bad');
    expect(await screen.findByText(/Ticket/)).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /GRP-1/ })).toBeNull();
    first.unmount();

    mockFetch({
      loggedIn: true,
      groups: [
        findingGroup(2, { id: 'grp-ok', ticket: { status: 'done', external_ref: 'GRP-2', url: 'https://jira.example.com/browse/GRP-2' } as never }),
      ],
    });
    renderApp('/workflow?tab=groups&sel=grp-ok');
    expect(await screen.findByRole('link', { name: /GRP-2/ })).toHaveAttribute('href', 'https://jira.example.com/browse/GRP-2');
  });

  it('uses a separate cache key for group preview so opening /findings?q=group:<id> does not crash (H48)', async () => {
    mockFetch({
      loggedIn: true,
      role: 'admin',
      findings: [finding(1)],
      groups: [findingGroup(1, { id: 'grp-1', member_count: 1 })],
    });
    const user = userEvent.setup();
    renderApp('/workflow?tab=groups&sel=grp-1');
    const seeAll = await screen.findByRole('link', { name: /See all/ });
    await user.click(seeAll);
    expect(await screen.findByRole('grid')).toBeInTheDocument();
  });

  it('passes an optional filter when creating a group and lets triagers add matching findings (H49)', async () => {
    const calls = mockFetch({
      loggedIn: true,
      role: 'admin',
      apps: [app(1, { name: 'Shop' })],
      groups: [findingGroup(1, { id: 'grp-1', member_count: 0 })],
    });
    const user = userEvent.setup();
    renderApp('/workflow?tab=groups&sel=grp-1');
    await user.click(await screen.findByRole('button', { name: 'New group' }));
    const dialog = await screen.findByRole('dialog', { name: 'New group' });
    await user.type(within(dialog).getByLabelText('Name'), 'Critical fixes');
    await user.type(within(dialog).getByLabelText(/Initial findings filter/), 'risk:critical state:open');
    await user.click(within(dialog).getByRole('button', { name: 'Create group' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'POST' && c.url === '/api/v1/groups')).toBe(true));
    const createCall = calls.find((c) => c.method === 'POST' && c.url === '/api/v1/groups')!;
    expect(JSON.parse(createCall.body!)).toMatchObject({ name: 'Critical fixes', q: 'risk:critical state:open' });

    const addInput = await screen.findByLabelText('Add findings by filter');
    await user.type(addInput, 'risk:high');
    await user.click(screen.getByRole('button', { name: 'Add matching' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'POST' && c.url === '/api/v1/groups/grp-1/members')).toBe(true));
    const addCall = calls.find((c) => c.method === 'POST' && c.url === '/api/v1/groups/grp-1/members')!;
    expect(JSON.parse(addCall.body!)).toEqual({ q: 'risk:high' });
  });
});
