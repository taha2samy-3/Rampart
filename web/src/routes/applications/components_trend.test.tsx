import { fireEvent, screen, within } from '@testing-library/react';
import { axe } from 'vitest-axe';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { appPage, mockFetch, renderApp } from '@/test/helpers';

afterEach(() => vi.unstubAllGlobals());

const day = (date: string, total: number, more: Record<string, unknown> = {}) => ({
  id: date, snapshot_date: date, critical: 0, high: 0, medium: 0, low: 0, info: 0, posture_score: 900, components_total: total,
  components_outdated: 3, components_direct: null, components_vulnerable: null, license_groups: null, created_at: `${date}T00:00:00Z`, ...more,
});

// The API gives the newest first. The first day is from before the new counts, and 12 December was not counted at all.
const rows = [
  day('2026-12-14', 45, { components_direct: 9, components_vulnerable: 4, license_groups: { permissive: 40, copyleft: 3, unused: 0 } }),
  day('2026-12-13', 44, { components_direct: 9, components_vulnerable: 6, license_groups: { permissive: 40, copyleft: 1, unused: 0 } }),
  day('2026-12-11', 40),
];

const pages = { 'app-1': appPage(1) };

async function section() {
  const h = await screen.findByRole('heading', { name: 'Components over time' });
  return h.closest('section')!;
}

describe('components over time (W8, D221)', () => {
  it('shows the counts of each day, and does not call an uncounted day zero', async () => {
    mockFetch({ loggedIn: true, role: 'admin', appPages: pages, applicationSnapshots: rows });
    const { container } = renderApp('/applications/app-1');
    const s = await section();
    const chart = await within(s).findByRole('figure', { name: 'Components over time' });
    expect(chart).toHaveTextContent('Latest: all 45, with a vulnerability 4, outdated 3, direct 9.');
    expect(chart).toHaveTextContent('up 5'); // all: 40 to 45
    expect(chart).toHaveTextContent('down 2'); // vulnerable: from its first counted day, 6 to 4
    const table = within(chart).getByRole('table', { hidden: true });
    const first = within(table).getByRole('row', { name: /2026-12-11/, hidden: true });
    expect(within(first).getAllByRole('cell', { hidden: true }).map((c) => c.textContent)).toEqual(['40', 'not counted', '3', 'not counted']);
    expect(within(table).queryByText('2026-12-12')).toBeNull();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('moves by day with the arrow keys, and stops at the ends', async () => {
    mockFetch({ loggedIn: true, role: 'admin', appPages: pages, applicationSnapshots: rows });
    renderApp('/applications/app-1');
    const chart = await within(await section()).findByRole('figure', { name: 'Components over time' });
    fireEvent.keyDown(chart, { key: 'ArrowLeft' });
    expect(chart).toHaveTextContent('all 44, with a vulnerability 6');
    for (let i = 0; i < 5; i++) fireEvent.keyDown(chart, { key: 'ArrowLeft' });
    expect(chart).toHaveTextContent('all 40, with a vulnerability not counted');
    fireEvent.keyDown(chart, { key: 'Escape' });
    expect(chart).toHaveTextContent('Latest: all 45');
  });

  it('breaks the line at a day without the count, and puts the days at their dates', async () => {
    mockFetch({ loggedIn: true, role: 'admin', appPages: pages, applicationSnapshots: rows });
    renderApp('/applications/app-1');
    const chart = await within(await section()).findByRole('figure', { name: 'Components over time' });
    const [all, vulnerable] = [...chart.querySelectorAll('path')].map((p) => p.getAttribute('d')!);
    expect(all!.match(/[ML][\d.]+/g)).toEqual(['M0.0', 'L213.3', 'L320.0']); // the 13th is two thirds of the way from the 11th to the 14th
    expect(vulnerable!.match(/[ML][\d.]+/g)).toEqual(['M213.3', 'L320.0']);
  });

  it('lists every licence group in force with its change, also an empty one', async () => {
    mockFetch({ loggedIn: true, role: 'admin', appPages: pages, applicationSnapshots: rows });
    renderApp('/applications/app-1');
    const s = await section();
    await within(s).findByText('copyleft');
    expect(within(s).getAllByRole('listitem').map((li) => li.textContent)).toEqual(['copyleftup 23', 'permissive40', 'unused0']);
  });

  it('says when nothing was counted, when the groups were not, and when none is in force', async () => {
    mockFetch({ loggedIn: true, role: 'admin', appPages: pages });
    const a = renderApp('/applications/app-1');
    expect(await screen.findByText('No day has been counted yet.')).toBeInTheDocument();
    a.unmount();
    mockFetch({ loggedIn: true, role: 'admin', appPages: pages, applicationSnapshots: [rows[2]!] });
    const b = renderApp('/applications/app-1');
    expect(await screen.findByText('The licence groups have not been counted yet.')).toBeInTheDocument();
    b.unmount();
    mockFetch({ loggedIn: true, role: 'admin', appPages: pages, applicationSnapshots: [{ ...rows[0]!, license_groups: {} }] });
    renderApp('/applications/app-1');
    expect(await screen.findByText('No licence group is in force.')).toBeInTheDocument();
  });
});
