import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { axe } from 'vitest-axe';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { appPage, mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const APP_ID = '01a1e562-93be-7b79-9762-615a097742e5';

const appWithTags = appPage(1, {
  id: APP_ID,
  slug: 'rampart-demo-app',
  name: 'Rampart Demo App',
  version: 'v1.4.0',
  tags: ['production', 'backend', 'pci-dss'],
});

const componentsList = [
  {
    name: 'log4j-core',
    version: '2.14.1',
    purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
    type: 'maven',
    license: 'The Apache Software License, Version 2.0',
    licenses: ['The Apache Software License, Version 2.0'],
    license_expression: 'Apache-2.0',
    license_ids: ['Apache-2.0'],
    licenses_not_recognised: [],
    license_groups: ['permissive'],
    vulnerabilities: 1,
  },
  {
    name: 'react',
    version: '18.2.0',
    purl: 'pkg:npm/react@18.2.0',
    type: 'npm',
    license: 'MIT',
    licenses: ['MIT'],
    license_expression: 'MIT',
    license_ids: ['MIT'],
    licenses_not_recognised: [],
    license_groups: ['permissive'],
    vulnerabilities: 0,
  },
  {
    name: 'gpl-tool',
    version: '1.0.0',
    purl: 'pkg:generic/gpl-tool@1.0.0',
    type: 'generic',
    license: 'GPL-3.0-only',
    licenses: ['GPL-3.0-only'],
    license_expression: 'GPL-3.0-only',
    license_ids: ['GPL-3.0-only'],
    licenses_not_recognised: [],
    license_groups: ['acme/strong-copyleft'],
    vulnerabilities: 0,
  },
  {
    name: 'odd-tool',
    version: '0.1.0',
    purl: 'pkg:generic/odd-tool@0.1.0',
    type: 'generic',
    license: 'Custom EULA',
    licenses: ['Custom EULA'],
    license_expression: null,
    license_ids: [],
    licenses_not_recognised: ['Custom EULA'],
    license_groups: [],
    vulnerabilities: 0,
  },
];

const licenseGroups = [
  { key: 'permissive', scope: 'cluster', name: 'permissive', description: 'Few conditions beyond notice.', licenses: ['MIT', 'Apache-2.0'], basis: 'Convention', state: 'ready' },
  { key: 'acme/strong-copyleft', scope: 'tenant', namespace: 'acme', name: 'strong-copyleft', description: '', licenses: ['GPL-3.0-only'], basis: '', state: 'ready' },
  { key: 'typo', scope: 'cluster', name: 'typo', description: '', licenses: [], basis: '', state: 'refused', reason: 'not SPDX licence ids: GPLv3' },
];

const risk = (r: Partial<Record<'critical' | 'high' | 'medium' | 'low', number>> = {}) => ({ critical: 0, high: 0, medium: 0, low: 0, ...r });
const LOG4J = 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1';

// app -> log4j-core (critical), react ; react -> loose-envify
const mockGraph = {
  asset_id: APP_ID,
  format: 'CycloneDX',
  spec_version: '1.5',
  root: 'app',
  has_dependencies: true,
  total_components: 4,
  direct_components: 2,
  transitive_components: 1,
  unreachable_components: 0,
  nodes: [
    { id: 'app', name: 'Rampart Demo App', version: '1.4.0', root: true, depth: 0, vulnerabilities: risk() },
    { id: LOG4J, name: 'log4j-core', version: '2.14.1', purl: LOG4J, direct: true, depth: 1, licenses: ['Apache-2.0'], vulnerabilities: risk({ critical: 1, high: 1 }) },
    { id: 'pkg:npm/react@18.2.0', name: 'react', version: '18.2.0', purl: 'pkg:npm/react@18.2.0', direct: true, depth: 1, vulnerabilities: risk() },
    { id: 'pkg:npm/loose-envify@1.4.0', name: 'loose-envify', version: '1.4.0', purl: 'pkg:npm/loose-envify@1.4.0', depth: 2, vulnerabilities: risk({ low: 1 }) },
  ],
  edges: [
    { from: 'app', to: LOG4J },
    { from: 'app', to: 'pkg:npm/react@18.2.0' },
    { from: 'pkg:npm/react@18.2.0', to: 'pkg:npm/loose-envify@1.4.0' },
  ],
};

function stubGraph(body: unknown, status = 200) {
  mockFetch({ loggedIn: true, appPages: { [APP_ID]: appWithTags }, inventory: { components: componentsList } });
  const inner = globalThis.fetch;
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url.includes('/sbom/graph')) {
      return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'Content-Type': status === 200 ? 'application/json' : 'application/problem+json' } }));
    }
    return inner(input, init);
  });
}

describe('Application Route: Tags, Licenses & Dependency Graph Tabs', () => {
  it('renders application version and tags in the header, as plain text', async () => {
    mockFetch({
      loggedIn: true,
      appPages: { [APP_ID]: appWithTags },
      inventory: { components: componentsList },
    });

    renderApp(`/applications/${APP_ID}`);

    expect(await screen.findByText('Rampart Demo App')).toBeInTheDocument();
    expect(screen.getByText('v1.4.0')).toBeInTheDocument();
    expect(screen.getByText('production, backend, pci-dss')).toBeInTheDocument();
  });

  it('lists licences as the server read them and the groups it resolved, without classifying in the browser', async () => {
    mockFetch({
      loggedIn: true,
      appPages: { [APP_ID]: appWithTags },
      inventory: { components: componentsList },
      licenseGroups,
    });

    renderApp(`/applications/${APP_ID}?tab=licenses`);

    expect(await screen.findByText(/ under \d licences?\./)).toBeInTheDocument();
    // every tab is mounted; read only the Licenses one
    const panel = within(screen.getByText(/ under \d licences?\./).closest<HTMLElement>('[role="tabpanel"]')!);
    // the SPDX expression is shown, not the raw name the POM gave
    expect(panel.getAllByText('Apache-2.0').length).toBeGreaterThan(0);
    expect(panel.getAllByText('GPL-3.0-only').length).toBeGreaterThan(0);
    // a string that is not SPDX is shown as given, and says so
    expect(panel.getByText('Custom EULA')).toBeInTheDocument();
    expect(panel.getByText('Not recognised as SPDX')).toBeInTheDocument();

    // the groups come from the API, with what they hold and their basis
    const groups = await panel.findByRole('region', { name: 'Licence groups' });
    expect(within(groups).getByText('Few conditions beyond notice.')).toBeInTheDocument();
    expect(within(groups).getByText('Convention')).toBeInTheDocument();
    expect(within(groups).getByText('this tenant')).toBeInTheDocument();
    expect(within(groups).getByText(/Licence group typo is refused and places no component: not SPDX licence ids: GPLv3/)).toBeInTheDocument();
    expect(within(groups).getByText(/SPDX licence list 3\.29\.0/)).toBeInTheDocument();

    // each licence row names its groups in words, from the component rows
    const table = within(panel.getAllByRole('table').find((t) => within(t).queryByRole('columnheader', { name: 'Licence' }))!);
    expect(table.getAllByText('permissive')).toHaveLength(2); // Apache-2.0 and MIT
    expect(table.getByText('acme/strong-copyleft')).toBeInTheDocument();
    expect(table.getByText('Not recognised')).toBeInTheDocument();

    // filter by a group
    await userEvent.selectOptions(panel.getByRole('combobox', { name: 'Show licences' }), 'group:acme/strong-copyleft');
    expect(table.queryByText('MIT')).not.toBeInTheDocument();
    expect(table.getByText('GPL-3.0-only')).toBeInTheDocument();
    await userEvent.selectOptions(panel.getByRole('combobox', { name: 'Show licences' }), 'all');

    // the drawer shows the packages and the string as the SBOM gave it
    const viewButtons = panel.getAllByRole('button', { name: /See packages/ });
    await userEvent.click(viewButtons[0]!);
    expect(panel.getAllByText('log4j-core').length).toBeGreaterThan(0);
    expect(panel.getByText('As the SBOM gives it: The Apache Software License, Version 2.0')).toBeInTheDocument();
  });

  it('says that no licence group is installed, and invents none', async () => {
    mockFetch({
      loggedIn: true,
      appPages: { [APP_ID]: appWithTags },
      inventory: { components: componentsList.map((c) => ({ ...c, license_groups: [] })) },
    });

    renderApp(`/applications/${APP_ID}?tab=licenses`);

    expect(await screen.findByText('No licence groups installed')).toBeInTheDocument();
    const panel = within(screen.getByText(/ under \d licences?\./).closest<HTMLElement>('[role="tabpanel"]')!);
    expect(panel.queryByRole('columnheader', { name: 'Licence groups' })).not.toBeInTheDocument();
    expect(panel.queryByText(/permissive|copyleft/i)).not.toBeInTheDocument();
    expect(panel.queryByRole('option', { name: 'In no group' })).not.toBeInTheDocument();
  });

  it('says what the OSI and the FSF say of each licence, from the synced list', async () => {
    mockFetch({
      loggedIn: true,
      appPages: { [APP_ID]: appWithTags },
      inventory: {
        components: [
          ...componentsList,
          { ...componentsList[1], name: 'dual', purl: 'pkg:npm/dual@1.0.0', license: 'MIT OR BUSL-1.1', licenses: ['MIT OR BUSL-1.1'], license_expression: 'MIT OR BUSL-1.1', license_ids: ['MIT', 'BUSL-1.1'] },
        ],
      },
      spdxLicenses: [
        { id: 'MIT', name: 'MIT License', osi_approved: true, fsf_libre: true, deprecated: false },
        { id: 'Apache-2.0', name: 'Apache License 2.0', osi_approved: true, fsf_libre: null, deprecated: false },
        { id: 'BUSL-1.1', name: 'Business Source License 1.1', osi_approved: false, fsf_libre: null, deprecated: false },
      ],
    });
    renderApp(`/applications/${APP_ID}?tab=licenses`);
    expect(await screen.findByText(/is what the SPDX licence list 3\.29\.0 says/)).toBeInTheDocument();
    const panel = within(screen.getByText(/ under \d licences?\./).closest<HTMLElement>('[role="tabpanel"]')!);
    const table = within(panel.getAllByRole('table').find((t) => within(t).queryByRole('columnheader', { name: 'OSI' }))!);
    const cells = (licence: string) => within(table.getByText(licence).closest('tr')!).getAllByRole('cell').map((c) => c.textContent);
    expect(cells('MIT')).toEqual(expect.arrayContaining(['Approved', 'Free']));
    expect(cells('Apache-2.0')).toEqual(expect.arrayContaining(['Approved', 'Not stated']));
    expect(cells('MIT OR BUSL-1.1')).toEqual(expect.arrayContaining(['MIT: approved, BUSL-1.1: not approved', 'MIT: free, BUSL-1.1: not stated']));
    expect(cells('GPL-3.0-only').filter((c) => c === 'Not stated')).toHaveLength(2); // not in the list read: nothing is claimed
    expect(cells('Custom EULA').filter((c) => c === 'Not known')).toHaveLength(2);

    await userEvent.selectOptions(panel.getByRole('combobox', { name: 'Show licences' }), 'notosi');
    expect(table.getByText('MIT OR BUSL-1.1')).toBeInTheDocument();
    expect(table.queryByText('GPL-3.0-only')).not.toBeInTheDocument();
    expect(table.queryByText('MIT')).not.toBeInTheDocument();
  });

  it.each([
    ['the feed has not run', undefined, /the SPDX licence list is not synced/],
    ['the list cannot be read', 'error' as const, /The SPDX licence list could not be read/],
  ])('shows no OSI or FSF column when %s', async (_name, spdxLicenses, words) => {
    mockFetch({ loggedIn: true, appPages: { [APP_ID]: appWithTags }, inventory: { components: componentsList }, spdxLicenses });
    renderApp(`/applications/${APP_ID}?tab=licenses`);
    expect(await screen.findByText(words, undefined, { timeout: 8000 })).toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: 'OSI', hidden: true })).not.toBeInTheDocument();
    expect(screen.queryByRole('option', { name: /OSI did not approve/, hidden: true })).not.toBeInTheDocument();
  }, 15000);

  it('says when the licence groups cannot be read', async () => {
    mockFetch({
      loggedIn: true,
      appPages: { [APP_ID]: appWithTags },
      inventory: { components: componentsList },
      licenseGroups: 'error',
    });

    renderApp(`/applications/${APP_ID}?tab=licenses`);

    expect(await screen.findByText(/The licence groups could not be read/)).toBeInTheDocument();
  });

  it('draws the dependency tree, marks what has findings, and shows how a component is reached', async () => {
    stubGraph(mockGraph);
    renderApp(`/applications/${APP_ID}?tab=graph`);

    // a sentence, not tiles: the counts come from the edges
    expect(await screen.findByText(/4 components: 2 the application uses directly and 1 it reaches through them/)).toBeInTheDocument();
    expect(screen.getByText(/2 components have open findings\./)).toBeInTheDocument();

    const tree = screen.getByRole('tree', { name: 'Dependencies' });
    // the first levels are open: the root and its two dependencies
    const log4j = within(tree).getByRole('treeitem', { name: /log4j-core 2\.14\.1, 2 open findings, worst Critical/ });
    expect(within(tree).getByRole('treeitem', { name: 'react 18.2.0' })).toHaveAttribute('aria-expanded', 'false');
    expect(within(tree).queryByRole('treeitem', { name: /loose-envify/ })).not.toBeInTheDocument();

    // the keyboard opens a branch and selects: ArrowRight on react opens it
    within(tree).getByRole('treeitem', { name: 'react 18.2.0' }).focus();
    await userEvent.keyboard('{ArrowRight}');
    expect(await within(tree).findByRole('treeitem', { name: /loose-envify 1\.4\.0, 1 open finding, worst Low/ })).toBeInTheDocument();

    await userEvent.click(log4j);
    const inspector = screen.getByRole('complementary', { name: 'Selected component' });
    expect(within(inspector).getByText('Used directly by the application.')).toBeInTheDocument();
    expect(within(inspector).getByText('Critical')).toBeInTheDocument();
    expect(within(inspector).getByText('How the application reaches it')).toBeInTheDocument();

    // the drawing, the toolbar and the inspector pass the accessibility checks, in both views
    expect(await axe(tree.closest('div[class*="grid"]') ?? tree)).toHaveNoViolations();
    await userEvent.click(screen.getByRole('button', { name: 'List' }));
    expect(await axe(screen.getByRole('tree', { name: 'Dependencies' }))).toHaveNoViolations();
  });

  it('finds a component by name and opens the way to it', async () => {
    stubGraph(mockGraph);
    renderApp(`/applications/${APP_ID}?tab=graph`);
    await screen.findByRole('tree', { name: 'Dependencies' });
    await userEvent.type(screen.getByRole('searchbox', { name: 'Find a component' }), 'loose');
    await userEvent.click(await screen.findByRole('button', { name: /loose-envify/ }));
    const tree = screen.getByRole('tree', { name: 'Dependencies' });
    expect(within(tree).getByRole('treeitem', { name: /loose-envify/ })).toHaveAttribute('aria-selected', 'true');
    expect(within(screen.getByRole('complementary', { name: 'Selected component' })).getByText('Reached through other components, 2 levels down.')).toBeInTheDocument();
  });

  it('shows only the paths that lead to findings, and the same tree as a list', async () => {
    stubGraph(mockGraph);
    renderApp(`/applications/${APP_ID}?tab=graph`);
    await screen.findByRole('tree', { name: 'Dependencies' });
    await userEvent.click(screen.getByRole('checkbox', { name: 'Only paths with open findings' }));
    const tree = screen.getByRole('tree', { name: 'Dependencies' });
    expect(within(tree).getByRole('treeitem', { name: /loose-envify/ })).toBeInTheDocument();
    expect(within(tree).getByRole('treeitem', { name: /log4j-core/ })).toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: 'List' }));
    const list = screen.getByRole('tree', { name: 'Dependencies' });
    expect(within(list).getAllByRole('treeitem')).toHaveLength(4); // app, log4j-core, react, loose-envify
  });

  it('says so when the SBOM states no dependencies, instead of drawing a flat list', async () => {
    stubGraph({ ...mockGraph, has_dependencies: false, edges: [], root: '', direct_components: 0, transitive_components: 0 });
    renderApp(`/applications/${APP_ID}?tab=graph`);
    expect(await screen.findByText('This SBOM has no dependency graph')).toBeInTheDocument();
    expect(screen.getByText(/lists 4 components but not what depends on what/)).toBeInTheDocument();
    expect(screen.queryByRole('tree')).not.toBeInTheDocument();
  });

  it('tells where the root is not linked and which components are not reached', async () => {
    stubGraph({ ...mockGraph, inferred_root: true, unreachable_components: 2 });
    renderApp(`/applications/${APP_ID}?tab=graph`);
    expect(await screen.findByText(/does not say what the application itself depends on/)).toBeInTheDocument();
    expect(screen.getByText('2 components are not reached from the application and are not drawn.')).toBeInTheDocument();
  });

  it('asks for an SBOM when there is none, and offers a retry when the request fails', async () => {
    stubGraph({ type: 'https://rampart.aspm.dev/problems/not-found', title: 'SBOM not found', status: 404 }, 404);
    renderApp(`/applications/${APP_ID}?tab=graph`);
    expect(await screen.findByText('No SBOM for this application yet')).toBeInTheDocument();
    expect(screen.getByText(/rampart sbom upload bom\.json --parser cyclonedx/)).toBeInTheDocument();
  });

  it('shows a failure with a retry', async () => {
    stubGraph({ type: 'https://rampart.aspm.dev/problems/internal', title: 'Boom', status: 500 }, 500);
    renderApp(`/applications/${APP_ID}?tab=graph`);
    expect(await screen.findByText('The dependency graph did not load')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument();
  });

  // An application with several assets has several SBOMs: the page showed the first one and did not say so (D249).
  it('names the asset whose graph is drawn when there are several, and draws the one picked', async () => {
    mockFetch({ loggedIn: true, appPages: { [APP_ID]: appWithTags }, inventory: { components: componentsList } });
    const inner = globalThis.fetch;
    const asked: string[] = [];
    const sbom = (asset_id: string, asset: string) => ({ id: `s-${asset_id}`, asset_id, asset, track: 'main', created_at: '2026-12-01T00:00:00Z', ingest_run_id: null, format: 'cyclonedx', spec_version: '1.5', component_count: 3, newest: true });
    vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const ok = (body: unknown) => Promise.resolve(new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } }));
      if (url.includes('/sbom/graph')) { asked.push(url); return ok(mockGraph); }
      if (/\/sboms(\?|$)/.test(url)) return ok({ application: APP_ID, track: '', items: [sbom('b', 'web'), sbom('a', 'api'), sbom('b', 'web')], tracks: ['main'], truncated: false });
      return inner(input, init);
    });
    renderApp(`/applications/${APP_ID}?tab=graph`);
    const pick = await screen.findByRole('combobox', { name: 'Asset' });
    expect(within(pick).getAllByRole('option').map((o) => o.textContent)).toEqual(['api', 'web']);
    await vi.waitFor(() => expect(asked.at(-1)).toContain('/api/v1/assets/a/sbom/graph'));
    await userEvent.selectOptions(pick, 'web');
    await vi.waitFor(() => expect(asked.at(-1)).toContain('/api/v1/assets/b/sbom/graph'));
    expect(asked.some((u) => u.includes('/applications/'))).toBe(false);
  });
});
