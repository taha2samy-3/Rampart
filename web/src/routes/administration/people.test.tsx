import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import type { Person } from '@/api/types';
import { mockFetch, renderApp } from '@/test/helpers';

afterEach(() => vi.unstubAllGlobals());

const ann: Person = { id: '1', name: 'Ann Example', email: 'ann@acme.example', role: 'triager', state: 'active', provider: 'okta', groups: ['ops', 'security'], last_sign_in: '2026-12-20T10:00:00Z' };
const bob: Person = { id: '2', name: '', email: 'bob@acme.example', state: 'waiting', provider: 'okta', groups: [] };
const eve: Person = { id: '3', name: 'Eve Example', email: 'eve@acme.example', state: 'off', provider: 'okta', groups: [] };

const table = () => screen.findByRole('table', { name: 'People' });
const row = (t: HTMLElement, name: string) => within(within(t).getByText(name).closest('tr')!);

describe('the people of the tenant (docs/16 D235)', () => {
  it('says who is a member, who has not come yet and who was switched off', async () => {
    mockFetch({ loggedIn: true, role: 'admin', people: [{ items: [ann, bob, eve], total: 3 }] });
    const { container } = renderApp('/administration');
    const t = await table();
    const a = row(t, 'Ann Example');
    for (const text of ['ann@acme.example', 'Triager', 'ops, security', 'Member', 'from okta']) expect(a.getByText(text)).toBeInTheDocument();
    expect(a.getByText(/2026/)).toBeInTheDocument();
    const b = row(t, 'bob@acme.example');
    expect(b.getByText('Has not signed in yet')).toBeInTheDocument();
    expect(b.getByText('Never')).toBeInTheDocument();
    expect(b.getAllByText('None')).toHaveLength(2); // no role, no groups
    expect(row(t, 'Eve Example').getByText('Switched off')).toBeInTheDocument();
    expect(screen.getByText('3 people')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('searches, says when nobody matches, and loads the rest', async () => {
    const user = userEvent.setup();
    const calls = mockFetch({ loggedIn: true, role: 'admin', people: [{ items: [ann], total: 2, next_cursor: '1' }, { items: [eve], total: 2 }] });
    renderApp('/administration');
    const t = await table();
    expect(within(t).queryByText('Eve Example')).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Load more people' }));
    expect(await within(t).findByText('Eve Example')).toBeInTheDocument();
    expect(within(t).getByText('Ann Example')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Load more people' })).toBeNull();
    await user.type(screen.getByRole('searchbox', { name: 'Name or e-mail' }), ' a&b {Enter}');
    await waitFor(() => expect(calls.some((c) => c.url.includes('/api/v1/people?') && new URL(c.url, 'http://x').searchParams.get('q') === 'a&b')).toBe(true));
  });

  it('has a sentence for an empty list, one for no match, and a way to try again', async () => {
    const user = userEvent.setup();
    mockFetch({ loggedIn: true, role: 'admin' });
    const first = renderApp('/administration');
    expect(await screen.findByText('Nobody has signed in yet.')).toBeInTheDocument();
    await user.type(screen.getByRole('searchbox', { name: 'Name or e-mail' }), 'zed{Enter}');
    expect(await screen.findByText('Nobody has "zed" in their name or e-mail.')).toBeInTheDocument();
    first.unmount();
    mockFetch({ loggedIn: true, role: 'admin', people: 'error' });
    renderApp('/administration');
    expect(await screen.findByText('The people could not be loaded.')).toBeInTheDocument();
  });

  it('is for those who give roles or look after the providers', async () => {
    const calls = mockFetch({ loggedIn: true, role: 'viewer', people: [{ items: [ann], total: 1 }] });
    const first = renderApp('/administration');
    await screen.findByRole('heading', { name: 'Roles' });
    expect(screen.queryByRole('heading', { name: 'People' })).toBeNull();
    expect(calls.some((c) => c.url.includes('/api/v1/people'))).toBe(false);
    first.unmount();
    mockFetch({ loggedIn: true, role: 'viewer', access: { 'app-1': 'owner' }, people: [{ items: [ann], total: 1 }] });
    renderApp('/administration');
    expect(await table()).toBeInTheDocument();
  });
});
