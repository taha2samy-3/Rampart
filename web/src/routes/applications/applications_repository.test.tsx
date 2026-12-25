import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { axe } from 'vitest-axe';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { app, appPage, mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const SHOP = 'github.com/acme/shop';
const open = (critical: number, high = 0) => ({ critical, high, medium: 0, low: 0 });
const apps = [
  app(1, { name: 'Legacy', open: open(1), risk_score: 900 }), // no repository
  app(2, { name: 'Shop main', type: 'repo', repository: SHOP, branch: 'main', environment: 'production', open: open(2, 1), risk_score: 870 }),
  app(3, { name: 'Billing', type: 'repo', repository: 'github.com/acme/billing', branch: 'main', open: open(0, 3), risk_score: 600 }),
  app(4, { name: 'Shop next', type: 'repo', repository: SHOP, branch: 'next', open: open(0, 1), risk_score: 500 }),
];
const release = (tag: string, over: Record<string, unknown> = {}) => ({
  applicationId: 'app-2', tag, commit: '0123456789abcdef', ingestRunId: 'r', firstSeen: '2026-11-01T00:00:00Z', lastSeen: '2026-11-02T00:00:00Z', latest: false, ...over,
});

describe('applications of a repository (AB5, D205)', () => {
  it('says which branch of which repository a row is, and where it runs', async () => {
    mockFetch({ loggedIn: true, apps });
    renderApp('/applications');
    const row = (await screen.findByText('Shop main')).closest('tr')!;
    expect(within(row).getByText(/^main of github\.com\/acme\/shop, Production\. /)).toBeInTheDocument();
    expect(within(screen.getByText('Legacy').closest('tr')!).queryByText(/ of /)).not.toBeInTheDocument();
  });

  it('groups the branches of a repository, sums what is open, and keeps the choice in the address', async () => {
    mockFetch({ loggedIn: true, apps });
    const { history, container } = renderApp('/applications');
    await screen.findByRole('option', { name: 'Repository' });
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Group by' }), 'Repository');
    await waitFor(() => expect(history.location.search).toContain('group=repository'));
    const heads = [...container.querySelectorAll('th[scope="rowgroup"]')].map((h) => h.textContent);
    // the repository of the riskiest application first; what is not a branch of a repository last
    expect(heads).toEqual([`${SHOP}2 branches, 2 critical, 2 high`, 'github.com/acme/billing1 branch, 3 high', 'Not one branch of a repository1 critical']);
    const names = within(screen.getByRole('grid', { name: 'Applications' })).getAllByRole('link').map((l) => l.textContent);
    expect(names).toEqual(['Shop main', 'Shop next', 'Billing', 'Legacy']);
    expect(await axe(container)).toHaveNoViolations();
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Group by' }), 'Nothing');
    await waitFor(() => expect(container.querySelector('th[scope="rowgroup"]')).toBeNull());
  });

  it('opens grouped from a link, and a value it does not know is not a group', async () => {
    mockFetch({ loggedIn: true, apps });
    const { container } = renderApp('/applications?group=repository');
    expect(await screen.findByRole('combobox', { name: 'Group by' })).toHaveValue('repository');
    await waitFor(() => expect(container.querySelectorAll('th[scope="rowgroup"]')).toHaveLength(3));
  });

  it('offers no grouping when no application has a repository', async () => {
    mockFetch({ loggedIn: true, apps: [app(1)] });
    renderApp('/applications?group=other');
    expect(await screen.findByText('Application 1')).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: 'Repository' })).not.toBeInTheDocument();
  });

  const page = (over: Record<string, unknown> = {}) => ({ 'app-2': appPage(2, { type: 'repo', repository: SHOP, branch: 'main', ...over }) });

  it('lists the releases on the application page, and shows the latest tag as its version', async () => {
    mockFetch({
      loggedIn: true, appPages: page({ version: 'release-9' }),
      releases: { patterns: ['release-*'], releases: [release('release-9', { latest: true, sbomId: 's' }), release('release-8', { commit: '' })] },
    });
    renderApp('/applications/app-2');
    const table = await screen.findByRole('table', { name: 'Releases' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(within(rows[0]!).getByText('latest')).toBeInTheDocument();
    expect(within(rows[0]!).getByText('0123456')).toBeInTheDocument();
    expect(within(rows[0]!).getByText('Kept')).toBeInTheDocument();
    expect(within(rows[1]!).queryByText('latest')).not.toBeInTheDocument();
    expect(within(rows[1]!).getByText('Not stated')).toBeInTheDocument();
    expect(within(rows[1]!).getByText('None')).toBeInTheDocument();
    expect(screen.getByTestId('app-version-badge')).toHaveTextContent(/^release-9$/);
  });

  it.each([
    ['no tags are configured', { patterns: [], releases: [] }, /^Not configured: releases\.tags/],
    ['no tag was scanned', { patterns: ['v*', 'r*'], releases: [] }, /No release scanned yet\. A scan of a tag that matches v\*, r\*/],
    ['the request fails', 'error' as const, 'The releases could not be loaded'],
  ])('says so when %s', async (_n, releases, words) => {
    mockFetch({ loggedIn: true, appPages: page(), releases });
    renderApp('/applications/app-2');
    expect(await screen.findByText(words)).toBeInTheDocument();
    expect(screen.queryByTestId('app-version-badge')).not.toBeInTheDocument();
  });

  it('shows no releases for an application that is not a branch of a repository', async () => {
    mockFetch({ loggedIn: true, appPages: { 'app-1': appPage(1) } });
    renderApp('/applications/app-1');
    expect(await screen.findByRole('heading', { name: 'Application 1', level: 1 })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Releases' })).not.toBeInTheDocument();
  });
});
