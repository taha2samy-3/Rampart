import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { SavedView } from '@/api/types';
import { mockFetch, renderApp } from '@/test/helpers';

afterEach(() => vi.unstubAllGlobals());

const views: SavedView[] = [
  { id: 'v-1', tenant_id: 't1', owner: 'Sara@acme.example', name: 'Mine', query: 'severity:critical', scope: 'tenant' },
  { id: 'v-2', tenant_id: 't1', owner: 'omar@acme.example', name: 'Of Omar', query: 'category:secrets', scope: 'tenant' },
];

async function openViews(role: 'viewer' | 'admin') {
  const calls = mockFetch({ loggedIn: true, role, views });
  renderApp('/findings');
  await userEvent.click(await screen.findByRole('button', { name: 'Views' }));
  return { calls, item: async (name: string) => (await screen.findByText(name)).closest<HTMLElement>('[role="menuitem"]')! };
}

// docs/16 D278: the server lets the owner of a view and an administrator delete it.
describe('deleting a saved view', () => {
  it('is offered for one that is your own, and not for that of somebody else', async () => {
    const { calls, item } = await openViews('viewer');
    expect(within(await item('Of Omar')).queryByRole('button')).toBeNull();
    await userEvent.click(within(await item('Mine')).getByRole('button', { name: 'Delete view' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'DELETE' && c.url === '/api/v1/views/v-1')).toBe(true));
  });

  it('is offered for every view to an administrator', async () => {
    const { item } = await openViews('admin');
    expect(within(await item('Mine')).getByRole('button', { name: 'Delete view' })).toBeInTheDocument();
    expect(within(await item('Of Omar')).getByRole('button', { name: 'Delete view' })).toBeInTheDocument();
  });
});
