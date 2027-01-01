import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { appPage, finding, mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const ID = '01a1e562-93be-7b79-9762-615a097742e5';
const app = appPage(1, { id: ID, slug: 'shop', name: 'Shop' });
const pkg = (name: string, over: Record<string, unknown> = {}) => ({
  name, version: '1.0.0', purl: `pkg:npm/${name}@1.0.0`, type: 'npm', track: 'main', asset_id: 'a-1', asset_name: 'shop', application_name: 'Shop', license: 'MIT', direct: false, vulnerabilities: 0, ...over,
});
const lodash = pkg('lodash', { vulnerabilities: 2, direct: true, latest_version: '1.0.3', outdated: 'patch', latest_registry: 'cluster/npmjs', latest_published_at: '2026-12-20T00:00:00Z' });
const express = pkg('express', { latest_version: '1.0.0', outdated: 'current' });
const priv = pkg('private-thing', { latest_error: 'no declared registry has this package' });
const zlib = pkg('zlib', { latest_version: '9f3c', license: 'Zlib' });
const bare = pkg('bare');

const show = async (components: unknown[]) => {
  const calls = mockFetch({ loggedIn: true, appPages: { [ID]: app }, inventory: { components } });
  const view = renderApp(`/applications/${ID}?tab=sbom`);
  return { calls, view, table: await screen.findByRole('table', { name: 'Application packages table' }) };
};
const row = (table: HTMLElement, name: string) => within(table).getByText(name).closest('tr')!;

// The registries' answers were sent with every package and shown only in the inventory (D249).
describe('the packages of an application', () => {
  it('says which packages are behind their newest version, and why the others have none', async () => {
    const { table } = await show([lodash, express, priv, zlib, bare]);
    expect(within(row(table, 'lodash')).getByText('1.0.3')).toBeInTheDocument();
    expect(within(row(table, 'lodash')).getByText('A patch behind').closest('[title]')).toHaveAttribute('title', 'from cluster/npmjs, published Dec 20, 2026');
    expect(within(row(table, 'express')).getByText('Up to date')).toBeInTheDocument();
    expect(within(row(table, 'private-thing')).getByText('Not found')).toHaveAttribute('title', 'no declared registry has this package');
    expect(within(row(table, 'zlib')).getByText('Not comparable')).toBeInTheDocument();
    expect(within(row(table, 'bare')).getByText('Not checked')).toBeInTheDocument();
    // A package without open vulnerabilities is not called clean: nobody may have analysed it.
    expect(within(row(table, 'bare')).getByText('None open')).toBeInTheDocument();
    expect(within(table).queryByText('Clean')).toBeNull();
    expect(screen.getByText('5 packages, 1 with open vulnerabilities, 1 behind the newest version')).toBeInTheDocument();
  });

  it('narrows the list by words and by what needs work', async () => {
    const { table } = await show([lodash, express, priv, zlib]);
    const filter = screen.getByRole('textbox', { name: 'Filter packages' });
    await userEvent.type(filter, 'zlib');
    expect(within(table).getAllByRole('row')).toHaveLength(2);
    await userEvent.clear(filter);
    for (const which of ['With open vulnerabilities', 'Behind the newest version']) {
      await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Which packages' }), which);
      expect(within(table).getAllByRole('row')).toHaveLength(2);
      expect(within(table).getByText('lodash')).toBeInTheDocument();
    }
    await userEvent.type(filter, 'express');
    expect(await screen.findByText('No package matches the filter.')).toBeInTheDocument();
  });

  it('opens a package beside the list with its open vulnerabilities only, and gives the focus back', async () => {
    const calls = mockFetch({ loggedIn: true, appPages: { [ID]: app }, inventory: { components: [lodash, bare] }, findings: [finding(1, 'high')] });
    const { container } = renderApp(`/applications/${ID}?tab=sbom`);
    const button = within(await screen.findByRole('table', { name: 'Application packages table' })).getByRole('button', { name: /lodash/ });
    await userEvent.click(button);
    const pane = await screen.findByRole('complementary', { name: 'Package' });
    expect(within(pane).getByText('The application asks for this package itself')).toBeInTheDocument();
    const link = await within(pane).findByRole('link', { name: 'All of them in Findings' });
    const asked = decodeURIComponent(link.getAttribute('href')!).replaceAll('+', ' ');
    expect(asked).toContain('app:shop');
    expect(asked).toContain('state:open,under_investigation,affected purl:"pkg:npm/lodash"');
    expect(calls.some((c) => decodeURIComponent(c.url).replaceAll('+', ' ').includes('state:open,under_investigation,affected purl:"pkg:npm/lodash"'))).toBe(true);
    expect(await axe(container)).toHaveNoViolations();
    await userEvent.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('complementary', { name: 'Package' })).toBeNull());
    expect(button).toHaveFocus();
  });

  it('claims nothing of a package whose SBOM has no graph, and asks for no findings when none is open', async () => {
    const { table, calls } = await show([bare]);
    await userEvent.click(within(table).getByRole('button', { name: /bare/ }));
    const pane = await screen.findByRole('complementary', { name: 'Package' });
    expect(within(pane).queryByText('Use')).toBeNull();
    expect(within(pane).getByText(/^Not known\. Nothing has compared this package/)).toBeInTheDocument(); // no analyzer here
    expect(calls.some((c) => c.url.includes('/findings') && c.url.includes('purl'))).toBe(false);
  });

  it('says that a package has none when something compared the packages', async () => {
    const { table } = await show([lodash, bare]);
    await userEvent.click(within(table).getByRole('button', { name: /bare/ }));
    const pane = await screen.findByRole('complementary', { name: 'Package' });
    expect(within(pane).getByText(/^None\. It has none/)).toBeInTheDocument();
  });

  it('names the asset and track only when there is more than one', async () => {
    const one = await show([lodash, bare]);
    expect(within(one.table).queryByRole('columnheader', { name: 'Asset' })).toBeNull();
    one.view.unmount();
    const two = await show([lodash, { ...lodash, track: 'staging' }]);
    expect(within(two.table).getByRole('columnheader', { name: 'Asset' })).toBeInTheDocument();
    expect(within(two.table).getByText('staging')).toBeInTheDocument();
  });

  it('draws a long list in steps', async () => {
    const { table } = await show(Array.from({ length: 230 }, (_, i) => pkg(`p${String(i).padStart(3, '0')}`)));
    expect(within(table).getAllByRole('row')).toHaveLength(201);
    await userEvent.click(screen.getByRole('button', { name: 'Show 30 more' }));
    expect(within(table).getAllByRole('row')).toHaveLength(231);
    expect(screen.queryByRole('button', { name: /^Show \d+ more$/ })).toBeNull();
  });

  it('says when the server cut the list', async () => {
    mockFetch({ loggedIn: true, appPages: { [ID]: app }, inventory: { components: [lodash], total: 6200, truncated: true } });
    renderApp(`/applications/${ID}?tab=sbom`);
    expect((await screen.findAllByText('The first 1 of 6200 packages are listed. Those with the most open vulnerabilities come first.')).length).toBeGreaterThan(0);
  });
});
