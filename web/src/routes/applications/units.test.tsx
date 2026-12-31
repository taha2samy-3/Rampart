import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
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

  it('keeps the unit in the panel while the pointer goes to the panel', async () => {
    mockFetch({ loggedIn: true, apps: [app(1)], hierarchy });
    renderApp('/applications?group=unit&view=tree');
    const tree = await screen.findByRole('region', { name: 'Business units tree' });
    const summary = screen.getByRole('complementary', { name: 'Unit summary' });
    const [fin, lake] = [within(tree).getByRole('button', { name: /^Financial services/ }), within(tree).getByRole('button', { name: /^Data lake/ })];
    await userEvent.hover(fin);
    await userEvent.unhover(fin);
    expect(within(summary).getByRole('heading', { name: 'Financial services' })).toBeInTheDocument(); // it was gone, and its link with it
    await userEvent.hover(lake);
    expect(within(summary).getByRole('heading', { name: 'Data lake' })).toBeInTheDocument();
    await userEvent.click(fin);
    await userEvent.hover(lake); // on the way to the panel
    expect(within(summary).getByRole('heading', { name: 'Financial services' })).toBeInTheDocument();
    await userEvent.click(lake);
    expect(within(summary).getByRole('heading', { name: 'Data lake' })).toBeInTheDocument();
  });
});

describe('the summary of a row', () => {
  const box = () => document.querySelector<HTMLElement>('[data-radix-popper-content-wrapper]');

  it('opens from the name of a unit, and only from the name', async () => {
    mockFetch({ loggedIn: true, apps: [app(1)], hierarchy });
    renderApp('/applications?group=unit');
    const table = await screen.findByRole('table', { name: 'Business units' });
    const row = within(table).getByText('Data lake').closest('tr')!;
    await userEvent.hover(within(row).getAllByRole('cell').at(-1)!);
    await new Promise((r) => setTimeout(r, 600));
    expect(box()).toBeNull();
    await userEvent.hover(within(table).getByRole('link', { name: 'Data lake' }));
    expect(await screen.findByRole('heading', { name: 'Data lake' })).toBeInTheDocument();
    expect(within(box()!).getByRole('link', { name: 'View open findings' })).toHaveAttribute('href', expect.stringContaining('hierarchy'));
    await userEvent.keyboard('{Escape}');
    expect(box()).toBeNull();
  });

  it('opens from the name of an application, also with the keyboard, and a press in it does not open the row', async () => {
    mockFetch({ loggedIn: true, apps: [app(1)] });
    const { history } = renderApp('/applications');
    const name = await screen.findByRole('link', { name: 'Application 1' });
    act(() => name.focus());
    const heading = await screen.findByRole('heading', { name: 'Application 1' });
    expect(within(box()!).getByText('Critical and high')).toBeInTheDocument();
    expect(name).toHaveAccessibleDescription(/^Critical and high: \d+/);
    fireEvent.click(heading);
    expect(history.location.pathname).toBe('/applications');
    fireEvent.click(within(box()!).getByRole('link', { name: 'View open findings' }));
    await waitFor(() => expect(history.location.pathname).toBe('/findings'));
  });
});
