import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { app, mockFetch, renderApp } from '@/test/helpers';
import { cardGoesUp } from './SummaryCards';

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

  it('switches to the 2D tree view, shows live summary on hover/focus, and collapses sub-units', async () => {
    mockFetch({ loggedIn: true, apps: [app(1)], hierarchy });
    const { history, container } = renderApp('/applications?group=unit');
    const toggle = await screen.findByRole('group', { name: 'Business unit view' });
    await userEvent.click(within(toggle).getByRole('button', { name: 'Tree' }));
    await waitFor(() => expect(history.location.search).toContain('view=tree'));

    const tree = await screen.findByRole('region', { name: 'Business units tree' });
    expect(tree.querySelectorAll('path[data-edge]').length).toBe(1);
    expect(within(tree).getByText('Data lake')).toBeInTheDocument();
    expect(within(tree).getByText('2 overdue')).toBeInTheDocument();
    expect(within(tree).getByText('1 application')).toBeInTheDocument();
    expect(within(tree).queryByText(/SLA/)).toBeNull();

    const summary = screen.getByRole('complementary', { name: 'Unit summary' });
    expect(within(summary).getByText(/Hover or focus a unit/)).toBeInTheDocument();

    const finBtn = within(tree).getByRole('button', { name: /^Financial services/ });
    await userEvent.hover(finBtn);
    expect(within(summary).getByRole('heading', { name: 'Financial services' })).toBeInTheDocument();
    expect(within(summary).getByText('acme/fintech')).toBeInTheDocument();
    expect(within(summary).getByText('pci')).toBeInTheDocument();
    expect(summary).toHaveTextContent('3 critical');
    const link = within(summary).getByRole('link', { name: 'View open findings' });
    const url = new URL(link.getAttribute('href')!, 'http://x');
    expect(url.searchParams.get('q')).toBe('hierarchy:fintech state:open,under_investigation,affected');

    // Pin on click, collapse hides child & edge, expand restores both.
    await userEvent.click(finBtn);
    await userEvent.unhover(finBtn);
    expect(within(summary).getByRole('heading', { name: 'Financial services' })).toBeInTheDocument();

    const collapseBtn = within(tree).getByRole('button', { name: 'Collapse Financial services' });
    await userEvent.click(collapseBtn);
    expect(within(tree).queryByText('Data lake')).toBeNull();
    expect(tree.querySelectorAll('path[data-edge]').length).toBe(0);

    await userEvent.click(within(tree).getByRole('button', { name: 'Expand Financial services' }));
    expect(within(tree).getByText('Data lake')).toBeInTheDocument();
    expect(tree.querySelectorAll('path[data-edge]').length).toBe(1);
    expect(await axe(container)).toHaveNoViolations();
  });

  it('shows floating summary cards on hover in both Business unit table and Applications table', async () => {
    mockFetch({ loggedIn: true, apps: [app(1)], hierarchy });
    const { container } = renderApp('/applications?group=unit');
    const table = await screen.findByRole('table', { name: 'Business units' });
    await userEvent.hover(within(table).getByText('Data lake').closest('tr')!);
    const unitSummary = await screen.findByRole('complementary', { name: 'Unit summary' });
    expect(within(unitSummary).getByRole('heading', { name: 'Data lake' })).toBeInTheDocument();
    expect(within(unitSummary).getByRole('link', { name: 'View open findings' })).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();

    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Group by' }), 'Nothing');
    const grid = await screen.findByRole('grid', { name: 'Applications' });
    await userEvent.hover(within(grid).getByText('Application 1').closest('tr')!);
    const appSummary = await screen.findByRole('complementary', { name: 'Application summary' });
    expect(within(appSummary).getByRole('heading', { name: 'Application 1' })).toBeInTheDocument();
    expect(within(appSummary).getByRole('link', { name: 'Open application' })).toBeInTheDocument();
    expect(within(appSummary).getByRole('link', { name: 'View open findings' })).toBeInTheDocument();
  });
});

describe('the summary of a row', () => {
  it('closes with Escape, and does not come back by itself', async () => {
    mockFetch({ loggedIn: true, apps: [app(1)], hierarchy });
    renderApp('/applications?group=unit');
    const table = await screen.findByRole('table', { name: 'Business units' });
    await userEvent.hover(within(table).getByText('Data lake'));
    expect(screen.getByRole('complementary', { name: 'Unit summary' })).toBeInTheDocument();
    await userEvent.keyboard('{Escape}');
    expect(screen.queryByRole('complementary', { name: 'Unit summary' })).toBeNull();
    await userEvent.hover(within(table).getByText('Ops'));
    expect(within(screen.getByRole('complementary', { name: 'Unit summary' })).getByRole('heading', { name: 'Ops' })).toBeInTheDocument();
  });

  it('calls the number of critical and high findings by its name', async () => {
    mockFetch({ loggedIn: true, apps: [app(1)] });
    renderApp('/applications');
    await userEvent.hover((await screen.findAllByRole('row')).at(-1)!);
    const card = await screen.findByRole('complementary', { name: 'Application summary' });
    expect(within(card).getByText('Critical and high')).toBeInTheDocument();
    expect(within(card).queryByText('Exposure')).toBeNull();
  });

  it('goes to the top of the window when it would cover its own row', () => {
    const row = (top: number) => ({ top, bottom: top + 53 });
    expect(cardGoesUp(row(200), 400, 900)).toBe(false); // free: the card starts at 484
    expect(cardGoesUp(row(431), 400, 900)).toBe(false); // it ends at 484
    expect(cardGoesUp(row(600), 400, 900)).toBe(true);
    expect(cardGoesUp(row(850), 400, 900)).toBe(true);
    expect([cardGoesUp(row(150), 400, 500), cardGoesUp(row(400), 400, 500)]).toEqual([false, true]); // it fits nowhere
  });
});
