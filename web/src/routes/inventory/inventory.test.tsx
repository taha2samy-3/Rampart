import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { mockFetch, renderApp } from '@/test/helpers';
import { ageInWords } from '@/lib/format';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const asset = { id: 'a-1', name: 'shop', kind: 'repository', application_name: 'Shop', critical_findings: 1, high_findings: 2, medium_findings: 0, low_findings: 0, total_findings: 3, component_count: 2 };
const lodash = { name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20?type=x', type: 'npm', license: 'MIT', vulnerabilities: 2, asset_id: 'a-1', asset_name: 'shop', application_name: 'Shop', track: 'main' };

// An SBOM that was uploaded and parsed never showed here: the page asked for endpoints that did not exist, and
// every failure was turned into an empty list, so it said "No matching components found" and nothing else.
describe('Inventory', () => {
  it('lists the assets and the packages of the SBOMs, with links that the findings filter understands', async () => {
    mockFetch({ loggedIn: true, inventory: { assets: [asset], components: [lodash, { ...lodash, asset_id: 'a-2', asset_name: 'api' }] } });
    renderApp('/inventory');
    const assets = await screen.findByRole('table', { name: 'Assets table' });
    await userEvent.click(within(assets).getByRole('button', { name: 'shop' }));
    const pane = await screen.findByRole('complementary', { name: 'Asset' });
    expect(within(pane).getByRole('link', { name: 'See them in Findings' }).getAttribute('href')).toContain('asset%3Aa-1');

    await userEvent.click(screen.getByRole('tab', { name: 'Packages' }));
    const comps = await screen.findByRole('table', { name: 'Components table' });
    expect(within(comps).getAllByText('lodash')).toHaveLength(2); // the same package on two assets is two rows
    expect(within(comps).getAllByText('MIT').length).toBe(2);
    // which application and which branch a package comes from: the same package on two tracks is two rows
    expect(within(comps).getAllByText('Shop').length).toBe(2);
    expect(within(comps).getAllByText(/, main$/).length).toBe(2);
    expect(within(comps).getAllByRole('link', { name: '2 open' })[0]!.getAttribute('href')).toContain('purl%3A%22pkg%3Anpm%2Flodash%22'); // no version, no qualifiers
  });

  it('shows the same package on each track of an asset, and filters by track or application', async () => {
    mockFetch({ loggedIn: true, inventory: { components: [lodash, { ...lodash, track: 'staging' }, { ...lodash, name: 'express', purl: 'pkg:npm/express@4.0.0', application_name: 'Billing' }] } });
    renderApp('/inventory');
    await userEvent.click(await screen.findByRole('tab', { name: 'Packages' }));
    const comps = await screen.findByRole('table', { name: 'Components table' });
    expect(within(comps).getAllByText('lodash')).toHaveLength(2);
    expect(within(comps).getByText('shop, staging')).toBeInTheDocument();
    await userEvent.type(screen.getByRole('textbox', { name: 'Filter by name, purl or version' }), 'billing');
    expect(within(comps).queryByText('lodash')).toBeNull();
    expect(within(comps).getByText('express')).toBeInTheDocument();
  });

  it('shows the latest version a registry reports, how far behind it is, and says so when nothing was checked', async () => {
    mockFetch({ loggedIn: true, inventory: { components: [
      { ...lodash, latest_version: '4.17.21', outdated: 'patch', latest_registry: 'cluster/npmjs', latest_published_at: '2026-12-20T00:00:00Z' },
      { ...lodash, name: 'express', purl: 'pkg:npm/express@5.0.0', version: '5.0.0', latest_version: '5.0.0', outdated: 'current' },
      { ...lodash, name: 'core', purl: 'pkg:npm/%40acme/core@1.0.0', latest_error: 'no declared registry has this package' },
      { ...lodash, name: 'glibc', purl: 'pkg:deb/debian/glibc@2.36', type: 'deb' },
    ] } });
    renderApp('/inventory');
    await userEvent.click(await screen.findByRole('tab', { name: 'Packages' }));
    const comps = await screen.findByRole('table', { name: 'Components table' });
    expect(within(comps).getByText('4.17.21')).toBeInTheDocument();
    expect(within(comps).getByText('A patch behind').closest('[title]')?.getAttribute('title')).toBe('from cluster/npmjs, published Dec 20, 2026');
    expect(within(comps).getByText('Up to date')).toBeInTheDocument();
    expect(within(comps).getByText('Not found').getAttribute('title')).toBe('no declared registry has this package');
    expect(within(comps).getByText('Not checked')).toBeInTheDocument();
  });

  it('shows how old the installed version is, and nothing when no registry gave its date', async () => {
    const ago = (days: number) => new Date(Date.now() - days * 86_400_000 - 60_000).toISOString();
    mockFetch({ loggedIn: true, inventory: { components: [{ ...lodash, published_at: ago(1500) }, { ...lodash, name: 'express', version: '9.1.0', purl: 'pkg:npm/express@9.1.0' }] } });
    renderApp('/inventory');
    await userEvent.click(await screen.findByRole('tab', { name: 'Packages' }));
    const comps = await screen.findByRole('table', { name: 'Components table' });
    expect(within(comps).getAllByText(/ old$/)).toHaveLength(1);
    expect(within(comps).getByText('4 years old').closest('[title]')?.getAttribute('title')).toMatch(/^Published \w+ \d+, \d{4}$/);
    expect(within(comps).getByText('9.1.0').closest('[title]')).toBeNull();
    expect([0, 1, 59, 60, 729, 730].map((d) => ageInWords(ago(d)))).toEqual(['published today', '1 day old', '59 days old', '1 month old', '23 months old', '2 years old']);
    expect(ageInWords('never')).toBe('');
  });

  it('says when the list is cut', async () => {
    mockFetch({ loggedIn: true, inventory: { components: [lodash], total: 900, truncated: true } });
    renderApp('/inventory');
    await userEvent.click(await screen.findByRole('tab', { name: 'Packages' }));
    expect(await screen.findByText('Showing 1 of 900 packages. Narrow the filter to see the rest.')).toBeInTheDocument();
  });

  it('reports a failed load instead of saying there is nothing', async () => {
    mockFetch({ loggedIn: true, inventory: { error: true } });
    renderApp('/inventory');
    expect(await screen.findByText('The inventory could not be loaded.', undefined, { timeout: 4000 })).toBeInTheDocument();
    expect(screen.queryByText('No assets')).toBeNull();
  });

  it('does not render an unimplemented component scan button', async () => {
    mockFetch({ loggedIn: true, inventory: { components: [lodash] } });
    renderApp('/inventory');
    await userEvent.click(await screen.findByRole('tab', { name: 'Packages' }));
    const comps = await screen.findByRole('table', { name: 'Components table' });
    expect(within(comps).queryByRole('button', { name: /Re-evaluate risk scores/i })).toBeNull();
  });

  // A tenant with more packages than one answer holds: a filter over what was sent would say there is none (D249).
  it('searches on the server once the list is cut, and in the browser otherwise', async () => {
    const calls = mockFetch({ loggedIn: true, inventory: { components: [lodash], total: 900, truncated: true } });
    renderApp('/inventory');
    await userEvent.click(await screen.findByRole('tab', { name: 'Packages' }));
    await screen.findByRole('table', { name: 'Components table' });
    await userEvent.type(screen.getByRole('textbox', { name: 'Filter by name, purl or version' }), 'zlib');
    await waitFor(() => expect(calls.some((c) => c.url.includes('/inventory/components?q=zlib'))).toBe(true));
  });

  it('asks the server nothing more when it already sent every package', async () => {
    const calls = mockFetch({ loggedIn: true, inventory: { components: [lodash] } });
    renderApp('/inventory');
    await userEvent.click(await screen.findByRole('tab', { name: 'Packages' }));
    await screen.findByRole('table', { name: 'Components table' });
    await userEvent.type(screen.getByRole('textbox', { name: 'Filter by name, purl or version' }), 'zlib');
    expect(await screen.findByText('Nothing matches the filter.')).toBeInTheDocument();
    expect(calls.some((c) => c.url.includes('q=zlib'))).toBe(false);
  });

  it('never calls a package clean: it says that none is open', async () => {
    mockFetch({ loggedIn: true, inventory: { components: [{ ...lodash, vulnerabilities: 0 }] } });
    renderApp('/inventory');
    await userEvent.click(await screen.findByRole('tab', { name: 'Packages' }));
    const comps = await screen.findByRole('table', { name: 'Components table' });
    expect(within(comps).getByText('None open')).toBeInTheDocument();
    expect(within(comps).queryByRole('link')).toBeNull();
  });

  it('has no accessibility violations', async () => {
    mockFetch({ loggedIn: true, inventory: { assets: [asset], components: [lodash] } });
    const { container } = renderApp('/inventory');
    await screen.findByRole('table', { name: 'Assets table' });
    expect(await axe(container)).toHaveNoViolations();
  });
});
