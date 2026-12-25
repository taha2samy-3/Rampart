import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import { app, mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

it('shows nothing of the old tenant after a switch, and leaves the page of one of its objects', async () => {
  const theirs = app(1, { name: 'Checkout of Acme' });
  const scenario: Parameters<typeof mockFetch>[0] = { loggedIn: true, apps: [theirs] };
  mockFetch(scenario);
  const user = userEvent.setup();
  const { history } = renderApp('/applications');
  await user.click(await screen.findByText('Checkout of Acme'));
  await waitFor(() => expect(history.location.pathname).toBe('/applications/app-1'));

  scenario.apps = [app(2, { name: 'Search of Globex' })];
  await user.click(screen.getByRole('button', { name: /^Tenant/ }));
  await user.click(await screen.findByRole('menuitemradio', { name: 'Globex' }));
  expect(await screen.findByText('Search of Globex')).toBeInTheDocument(); // the list was read a moment ago: a cache would still answer
  expect(screen.queryByText('Checkout of Acme')).toBeNull();
  expect(history.location.pathname).toBe('/applications');
});
