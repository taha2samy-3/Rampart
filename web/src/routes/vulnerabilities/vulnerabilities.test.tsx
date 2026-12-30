import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { VulnerabilitySummary } from '@/api/types';
import { mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  window.localStorage.clear();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const vuln = (id: string, over: Partial<VulnerabilitySummary> = {}): VulnerabilitySummary => ({
  id, title: `Title of ${id}`, severity: 'high', risk_score: 640, kev: false, applications: 1, assets: 1, open_findings: 1, ...over,
});
const cells = (id: string) => within(screen.getByText(id).closest('tr')!).getAllByRole('cell').map((c) => c.textContent);

describe('Vulnerabilities', () => {
  it("shows the server's counts, and does not call an unknown probability zero", async () => {
    mockFetch({ loggedIn: true, vulnerabilityList: () => ({ total: 4, items: [
      vuln('CVE-2021-44228', { severity: 'critical', risk_score: 990, cvss_score: 10.0, epss_score: 0.97, kev: true, applications: 12, assets: 40, open_findings: 1250 }),
      vuln('CVE-2020-1'), vuln('CVE-2020-2', { epss_score: 0 }), vuln('CVE-2020-3', { cvss_score: 7.5, epss_score: 0.0004, title: 'CVE-2020-3' }),
    ] }) });
    renderApp('/vulnerabilities');
    await screen.findByRole('table', { name: 'Vulnerabilities' });
    expect(cells('CVE-2021-44228')).toEqual(['CVE-2021-44228Title of CVE-2021-44228', 'Critical', '990', '10.0', '97.0%', 'Yes, in KEV', '12', '40', '1250']);
    expect(cells('CVE-2020-1').slice(3, 6)).toEqual(['Not scored', 'Not known', 'Not in KEV']);
    expect(cells('CVE-2020-2')[4]).toBe('0.0%');
    expect(cells('CVE-2020-3').slice(0, 5)).toEqual(['CVE-2020-3', 'High', '640', '7.5', '<0.1%']); // an id is not repeated as its title
    expect(screen.getByRole('status', { name: '' })).toHaveTextContent('4 vulnerabilities');
    const open = screen.getByRole('link', { name: '1250 open findings of CVE-2021-44228' });
    expect(new URL(open.getAttribute('href')!, 'http://x').searchParams.get('q')).toBe('cve:CVE-2021-44228 state:open,under_investigation,affected');
  });

  it('searches and pages on the server', async () => {
    const asked: string[] = [];
    mockFetch({ loggedIn: true, vulnerabilityList: (p) => {
      asked.push(p.toString());
      if (p.get('q') || p.get('kev')) return { items: [], total: 0 };
      return p.get('cursor') ? { items: [vuln('CVE-2')], total: 2 } : { items: [vuln('CVE-1')], total: 2, next_cursor: 'next' };
    } });
    const user = userEvent.setup();
    renderApp('/vulnerabilities');
    await user.click(await screen.findByRole('button', { name: 'Show more' }));
    expect(await screen.findByText('CVE-2')).toBeInTheDocument();
    expect(screen.getByText('CVE-1')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Show more' })).toBeNull();

    await user.click(screen.getByRole('checkbox', { name: 'Known to be exploited (CISA KEV)' }));
    expect(await screen.findByText('No vulnerability matches')).toBeInTheDocument();
    await user.type(screen.getByRole('searchbox', { name: 'Id or title' }), ' log4j ');
    await waitFor(() => expect(asked.at(-1)).toBe('q=log4j&kev=true'));
    expect(asked).toContain('cursor=next');
    expect(asked.filter((a) => a.startsWith('q='))).toHaveLength(1); // not one request for each letter
  });

  it('says that nothing is open, and reports a failed load as one', async () => {
    mockFetch({ loggedIn: true });
    const { unmount } = renderApp('/vulnerabilities');
    expect(await screen.findByText('No open vulnerabilities')).toBeInTheDocument();
    unmount();
    mockFetch({ loggedIn: true, vulnerabilityList: 'error' });
    renderApp('/vulnerabilities');
    expect(await screen.findByText('Vulnerabilities could not be loaded.', undefined, { timeout: 4000 })).toBeInTheDocument();
    expect(screen.queryByText('No open vulnerabilities')).toBeNull();
  });

  it('asks for one package when the list was cut, and says which one with the chart off', async () => {
    const asked: string[][] = [];
    const point = (id: string, pkg: string) => ({ vulnerability_id: id, title: id, severity: 'high' as const, risk_score: 1, cvss_score: 7, epss_score: 0.1, kev: false, package: pkg, purl_base: `pkg:npm/${pkg}`, applications: 1, open_findings: 1 });
    const pkg = (name: string, n: number) => ({ key: `pkg:npm/${name}`, name, purl_base: `pkg:npm/${name}`, vulnerabilities: n, open_findings: n, kev: 0, max_severity: 'high' as const });
    mockFetch({
      loggedIn: true,
      vulnerabilityList: () => ({ items: [vuln('CVE-1')], total: 1 }),
      vulnerabilityMatrix: (p) => {
        const only = p.getAll('package');
        asked.push(only);
        const base = { packages: [pkg('lodash', 3), pkg('qs', 1)], total_packages: 2, without_epss: 0, without_cvss: 0, unscored: 0 };
        return only.length > 0
          ? { ...base, points: ['CVE-1', 'CVE-2', 'CVE-3'].map((id) => point(id, 'lodash')), total_points: 3 }
          : { ...base, points: [point('CVE-1', 'lodash')], total_points: 900, truncated: true };
      },
    });
    const user = userEvent.setup();
    renderApp('/vulnerabilities');
    expect(await screen.findByRole('tab', { name: 'By package (900)' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /^lodash/ }));
    expect(await screen.findByRole('tab', { name: 'By package (3)' })).toHaveAttribute('aria-selected', 'true');
    const table = await screen.findByRole('table', { name: 'By package' });
    expect(within(table).getByText('CVE-3')).toBeInTheDocument();
    expect(asked).toEqual([[], ['pkg:npm/lodash']]);

    await user.click(screen.getByRole('checkbox', { name: 'CVSS vs EPSS chart' }));
    expect(screen.getByText('Package filter: lodash')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Show all packages' }));
    expect(screen.queryByText('Package filter: lodash')).toBeNull();
    expect(screen.getByRole('tab', { name: 'By package (900)' })).toBeInTheDocument();
  });
});
