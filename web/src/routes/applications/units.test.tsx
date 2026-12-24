import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { app, mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const unit = (id: string, path: string, name: string, critical: number, over = {}) => ({
  id, path, name, app_count: 2, children_count: 0, open: { critical, high: 0, medium: 0, low: 0 }, risk_score: critical ? 900 : 0, sla_breached: 0, ...over,
});
const hierarchy = [
  unit('1', 'fintech', 'Financial services', 3, { resource: 'acme/fintech', tags: ['pci'] }),
  unit('2', 'fintech.data_lake', 'Data lake', 3, { parent_id: '1', app_count: 1, sla_breached: 2 }),
  unit('3', 'ops', 'Ops', 0, { app_count: 0 }),
];

describe('applications by business unit (D244)', () => {
  it('shows the units as a tree with what is under each, and opens their findings', async () => {
    mockFetch({ loggedIn: true, apps: [app(1)], hierarchy });
    const { history, container } = renderApp('/applications');
    await userEvent.selectOptions(await screen.findByRole('combobox', { name: 'Group by' }), 'Business unit');
    await waitFor(() => expect(history.location.search).toContain('group=unit'));
    const table = await screen.findByRole('table', { name: 'Business units' });
    expect(within(table).getAllByRole('link').map((l) => l.textContent)).toEqual(['Financial services', 'Data lake', 'Ops']);
    const lake = within(table).getByText('Data lake').closest('tr')!;
    expect(lake.textContent).toContain('3 critical');
    expect(within(lake).getByText('Data lake').parentElement).toHaveStyle({ paddingInlineStart: '20px' });
    expect(within(table).getByText('fintech').parentElement!.textContent).toBe('fintech, pci');
    expect(within(table).getByText('Ops').closest('tr')!.textContent).toContain('None open');
    const url = new URL(within(lake).getByRole('link').getAttribute('href')!, 'http://x');
    expect(url.searchParams.get('q')).toBe('hierarchy:fintech.data_lake state:open,under_investigation,affected');
    expect(await axe(container)).toHaveNoViolations();
  });

  it('says how to declare units when there are none', async () => {
    mockFetch({ loggedIn: true, apps: [app(1)], hierarchy: [] });
    renderApp('/applications?group=unit');
    expect(await screen.findByText('No business units yet')).toBeInTheDocument();
    expect(screen.getByText(/HierarchyNode/)).toBeInTheDocument();
  });

  it('shows the problem when they cannot be loaded', async () => {
    mockFetch({ loggedIn: true, apps: [app(1)], hierarchy: 'error' });
    renderApp('/applications?group=unit');
    expect(await screen.findByText('The business units could not be loaded', undefined, { timeout: 5000 })).toBeInTheDocument();
  });
});
