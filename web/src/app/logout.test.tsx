import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { mockFetch, renderApp } from '@/test/helpers';

vi.mock('@/lib/nav', async (orig) => ({ ...(await orig<typeof import('@/lib/nav')>()), navigateTo: vi.fn() }));
import { externalURL, navigateTo } from '@/lib/nav';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe('signing out', () => {
  // It used to leave the person on the same page: the cache was cleared before the session was set to "none", which
  // detached the bootstrap from the session, so the login page still saw a session and sent them straight back.
  it('leaves the page and shows the sign-in screen', async () => {
    mockFetch({ loggedIn: true, role: 'admin' });
    const { history } = renderApp('/feeds');
    await screen.findByRole('heading', { level: 1, name: 'Feeds' });

    await userEvent.click(screen.getByRole('button', { name: /user menu|account/i }));
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Sign out' }));

    await waitFor(() => expect(history.location.pathname).toBe('/login'));
    // the sign-in screen, not the page that was open
    expect(await screen.findByRole('heading', { name: 'Sign in to Rampart' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { level: 1, name: 'Feeds' })).toBeNull();
  });

  it('goes to the identity provider when the server says where its logout is', async () => {
    mockFetch({ loggedIn: true, role: 'admin', logoutRedirect: 'https://idp.example.com/logout?id_token_hint=x' });
    renderApp('/feeds');
    await screen.findByRole('heading', { level: 1, name: 'Feeds' });
    await userEvent.click(screen.getByRole('button', { name: /user menu|account/i }));
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Sign out' }));
    await waitFor(() => expect(navigateTo).toHaveBeenCalledWith('https://idp.example.com/logout?id_token_hint=x'));
  });

  it('never follows a redirect that is not an http(s) address, and shows the sign-in screen', async () => {
    mockFetch({ loggedIn: true, role: 'admin', logoutRedirect: 'javascript:alert(1)' });
    const { history } = renderApp('/feeds');
    await screen.findByRole('heading', { level: 1, name: 'Feeds' });
    await userEvent.click(screen.getByRole('button', { name: /user menu|account/i }));
    await userEvent.click(await screen.findByRole('menuitem', { name: 'Sign out' }));
    await waitFor(() => expect(history.location.pathname).toBe('/login'));
    expect(navigateTo).not.toHaveBeenCalled();
  });
});

describe('externalURL', () => {
  it.each([
    ['https://idp.example.com/logout', 'https://idp.example.com/logout'],
    ['http://localhost:8080/x', 'http://localhost:8080/x'],
    ['javascript:alert(1)', undefined],
    ['data:text/html,x', undefined],
    ['/login', undefined],
    ['', undefined],
    [undefined, undefined],
    [42, undefined],
  ])('%s', (v, want) => expect(externalURL(v)).toBe(want));
});
