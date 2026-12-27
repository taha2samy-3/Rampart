import { screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { acceptance, findingGroup, mockFetch, renderApp } from '@/test/helpers';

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
});
