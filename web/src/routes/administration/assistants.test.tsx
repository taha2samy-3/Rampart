import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import type { Assistant, Assistants } from '@/api/types';
import { mockFetch, renderApp } from '@/test/helpers';

afterEach(() => vi.unstubAllGlobals());

const desk: Assistant = { id: 'a1', client: 'Desk', address: 'http://127.0.0.1:43110/callback', person: 'ann@acme.example', may_write: true, created_at: '2026-12-01T10:00:00Z', last_used_at: '2026-12-20T10:00:00Z', expires_at: '2026-12-31T10:00:00Z' };
const cloud: Assistant = { id: 'a2', client: '', address: 'https://assistant.example/back', person: 'bob@acme.example', may_write: false, created_at: '2026-12-01T10:00:00Z', expires_at: '2026-12-31T10:00:00Z' };
const all = (): Assistants => ({ url: 'https://rampart.example/mcp', everyone: true, items: [desk, cloud] });

const table = () => screen.findByRole('table', { name: 'AI assistants' });
const row = (t: HTMLElement, name: string) => within(within(t).getByText(name).closest('tr')!);

describe('the assistants that are connected (docs/16 D242)', () => {
  it('says whose they are, what they may do, and when they end', async () => {
    mockFetch({ loggedIn: true, role: 'admin', assistants: all() });
    const { container } = renderApp('/administration');
    const t = await table();
    const a = row(t, 'Desk');
    for (const text of ['ann@acme.example', 'On their computer', 'Read and change']) expect(a.getByText(text)).toBeInTheDocument();
    expect(a.getAllByText(/2026/)).toHaveLength(2);
    const b = row(t, 'Without a name');
    for (const text of ['bob@acme.example', 'assistant.example', 'Read', 'Never']) expect(b.getByText(text)).toBeInTheDocument();
    expect(screen.getByText('https://rampart.example/mcp')).toBeInTheDocument();
    expect(screen.getByText('rampart mcp')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('disconnects one, and takes it off the list', async () => {
    const user = userEvent.setup();
    const calls = mockFetch({ loggedIn: true, role: 'admin', assistants: all() });
    renderApp('/administration');
    await table();
    await user.click(screen.getByRole('button', { name: 'Disconnect Desk of ann@acme.example' }));
    expect(await screen.findByText('Desk is disconnected.')).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText('ann@acme.example')).toBeNull());
    expect(screen.getByText('bob@acme.example')).toBeInTheDocument();
    expect(calls.filter((c) => c.method === 'DELETE').map((c) => c.url)).toEqual(['/api/v1/assistants/a1']);
  });

  it('says when it could not be disconnected', async () => {
    const user = userEvent.setup();
    const sc = { loggedIn: true, role: 'viewer' as const, assistants: { ...all(), everyone: false } };
    mockFetch(sc);
    renderApp('/administration');
    await table();
    sc.assistants = { ...sc.assistants, items: [] };
    await user.click(screen.getByRole('button', { name: 'Disconnect Desk of ann@acme.example' }));
    expect(await screen.findByText('Assistant not found')).toBeInTheDocument();
  });

  it('a person sees their own, without the column of names', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', assistants: { ...all(), everyone: false, items: [desk] } });
    renderApp('/administration');
    const t = await table();
    expect(within(t).queryByRole('columnheader', { name: 'Connected by' })).toBeNull();
    expect(within(t).queryByText('ann@acme.example')).toBeNull();
  });

  it('has a sentence for nobody, for a server that lets none connect, and a way to try again', async () => {
    mockFetch({ loggedIn: true, role: 'admin', assistants: { ...all(), items: [] } });
    const one = renderApp('/administration');
    expect(await screen.findByText('Nobody has connected an assistant.')).toBeInTheDocument();
    one.unmount();
    mockFetch({ loggedIn: true, role: 'viewer', assistants: { ...all(), everyone: false, items: [] } });
    const two = renderApp('/administration');
    expect(await screen.findByText('You have not connected an assistant.')).toBeInTheDocument();
    two.unmount();
    mockFetch({ loggedIn: true, role: 'admin' });
    const three = renderApp('/administration');
    expect(await screen.findByText(/mcp.enabled is off/)).toBeInTheDocument();
    expect(screen.getByText('rampart mcp')).toBeInTheDocument();
    expect(screen.queryByText('You have not connected an assistant.')).toBeNull();
    three.unmount();
    mockFetch({ loggedIn: true, role: 'admin', assistants: 'error' });
    renderApp('/administration');
    expect(await screen.findByText('The assistants could not be loaded.')).toBeInTheDocument();
  });
});
