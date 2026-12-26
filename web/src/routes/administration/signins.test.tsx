import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import type { AccessToken, SignIn } from '@/api/types';
import { mockFetch, renderApp } from '@/test/helpers';

afterEach(() => vi.unstubAllGlobals());

const times = { signed_in_at: '2026-12-26T08:00:00Z', last_seen_at: '2026-12-26T10:00:00Z', expires_at: '2026-12-27T08:00:00Z' };
const here: SignIn = { id: 's1', person: 'ann@acme.example', provider: 'okta', current: true, ...times };
const his: SignIn = { id: 's2', person: 'bob@acme.example', current: false, ...times };
const cli: AccessToken = { id: 't1', kind: 'person', name: 'bob@acme.example', role: 'viewer', created_at: '2026-12-20T10:00:00Z', expires_at: '2027-01-19T10:00:00Z', current: false };
const ci: AccessToken = { id: 't2', kind: 'pipeline', name: 'github:acme/shop', role: 'ingest', scan_source: 'nightly', created_at: '2026-12-26T10:00:00Z', last_used_at: '2026-12-26T10:01:00Z', expires_at: '2026-12-26T10:15:00Z', current: false };
const first: AccessToken = { id: 't3', kind: 'server', name: 'admin@rampart.local', role: 'admin', created_at: '2026-12-01T10:00:00Z', current: false };
const list = <T,>(items: T[], everyone = true, total = items.length) => ({ everyone, total, items });

const table = (name: string) => screen.findByRole('table', { name });
const row = (t: HTMLElement, text: string) => within(within(t).getByText(text).closest('tr')!);
const ended = (calls: { method: string; url: string }[]) => calls.filter((c) => c.method === 'DELETE').map((c) => c.url);

describe('who is signed in (docs/16 D268)', () => {
  it('says who, how and since when, and does not offer to end the one that looks', async () => {
    mockFetch({ loggedIn: true, role: 'admin', sessions: list([here, his]), tokens: list([cli]) });
    const { container } = renderApp('/administration');
    const t = await table('Signed in now');
    const a = row(t, 'ann@acme.example');
    expect(a.getByText('okta')).toBeInTheDocument();
    expect(a.getByText('This browser')).toBeInTheDocument();
    expect(a.queryByRole('button')).toBeNull();
    expect(a.getAllByText(/2026/)).toHaveLength(3);
    const b = row(t, 'bob@acme.example');
    expect(b.getByText('Local account')).toBeInTheDocument();
    expect(b.getByRole('button', { name: /^Sign out bob@acme\.example, signed in since .*2026/ })).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('ends one, and takes it off the list', async () => {
    const user = userEvent.setup();
    const calls = mockFetch({ loggedIn: true, role: 'admin', sessions: list([here, his]) });
    renderApp('/administration');
    await user.click(within(await table('Signed in now')).getByRole('button', { name: /^Sign out bob/ }));
    expect(await screen.findByText('bob@acme.example is signed out of that browser.')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText('bob@acme.example')).toBeNull());
    expect(screen.getByText('ann@acme.example')).toBeInTheDocument();
    expect(ended(calls)).toEqual(['/api/v1/sessions/s2']);
  });

  it('says that it ended already, and looks again', async () => {
    const user = userEvent.setup();
    const sc = { loggedIn: true, role: 'admin' as const, sessions: list([here, his]) };
    mockFetch(sc);
    renderApp('/administration');
    const t = await table('Signed in now');
    sc.sessions = list([here]);
    await user.click(within(t).getByRole('button', { name: /^Sign out bob/ }));
    expect(await screen.findByText('It was not found, or it ended already')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText('bob@acme.example')).toBeNull());
  });

  it('a person sees their own, without the column of names', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', sessions: list([here], false) });
    renderApp('/administration');
    const t = await table('Signed in now');
    expect(within(t).queryByRole('columnheader', { name: 'Person' })).toBeNull();
    expect(within(t).queryByText('ann@acme.example')).toBeNull();
    expect(within(t).getByText('okta')).toBeInTheDocument();
  });

  it('says how many it does not show', async () => {
    mockFetch({ loggedIn: true, role: 'admin', sessions: list([here, his], true, 740), tokens: list([cli]) });
    renderApp('/administration');
    expect(await screen.findByText('The list shows 2 of 740, the ones used last.')).toBeInTheDocument();
    expect(screen.queryByText(/shows 1 of/)).toBeNull();
  });
});

describe('the API tokens (docs/16 D268)', () => {
  it('says whose each is, what it may do, and when it was used', async () => {
    mockFetch({ loggedIn: true, role: 'admin', tokens: list([cli, first, ci]) });
    renderApp('/administration');
    const t = await table('API tokens');
    for (const text of ['Command line', 'Viewer', 'Never']) expect(row(t, 'bob@acme.example').getByText(text)).toBeInTheDocument();
    expect(row(t, 'github:acme/shop').getByText('Pipeline, source nightly')).toBeInTheDocument();
    expect(row(t, 'github:acme/shop').getByText('Upload reports')).toBeInTheDocument();
    expect(row(t, 'github:acme/shop').queryByText('Never')).toBeNull();
    expect(row(t, 'admin@rampart.local').getByText('Not tied to a person')).toBeInTheDocument();
    expect(row(t, 'admin@rampart.local').getAllByText('Never')).toHaveLength(2); // used, and ends
  });

  it('ends one', async () => {
    const user = userEvent.setup();
    const calls = mockFetch({ loggedIn: true, role: 'admin', tokens: list([cli, ci]) });
    renderApp('/administration');
    await user.click(within(await table('API tokens')).getByRole('button', { name: /^Revoke the token of github:acme\/shop made/ }));
    expect(await screen.findByText('The token of github:acme/shop is revoked.')).toBeInTheDocument();
    expect(ended(calls)).toEqual(['/api/v1/tokens/t2']);
  });

  it('asks before it revokes one that nobody can make again', async () => {
    const user = userEvent.setup();
    const calls = mockFetch({ loggedIn: true, role: 'admin', tokens: list([first, cli]) });
    renderApp('/administration');
    const press = async () => user.click(within(await table('API tokens')).getByRole('button', { name: /^Revoke the token of admin@rampart\.local/ }));
    await press();
    const dialog = await screen.findByRole('dialog', { name: 'Revoke this token?' });
    expect(within(dialog).getByText(/^admin@rampart\.local: .*cannot be undone/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(ended(calls)).toEqual([]);
    await press();
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Revoke' }));
    expect(await screen.findByText('The token of admin@rampart.local is revoked.')).toBeInTheDocument();
    expect(ended(calls)).toEqual(['/api/v1/tokens/t3']);
  });

  it('says that there is none, and that one list failed without hiding the other', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', sessions: 'error', tokens: list([], false) });
    renderApp('/administration');
    expect(await screen.findByText('No token is good now.')).toBeInTheDocument();
    expect(await screen.findByText('The sessions could not be loaded.')).toBeInTheDocument();
  });
});
