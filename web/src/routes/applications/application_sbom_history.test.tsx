import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { appPage, mockFetch, renderApp } from '@/test/helpers';
import type { ComponentHistory, SBOMDiff, SBOMListResponse, SBOMSummary } from '@/api/types';

// docs/54 W4, D159: the History view of an application's SBOM tab lists the uploads, compares two, and says when a
// package was first and last seen, from the API and nothing else.

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const APP_ID = '01931f6a-0000-7000-8000-0000000000a4';

function sbom(i: number, over: Partial<SBOMSummary> = {}): SBOMSummary {
  return {
    id: `0193aaaa-0000-7000-8000-00000000000${i}`,
    asset_id: 'asset-1',
    asset: 'shop',
    track: 'main',
    created_at: `2026-11-0${i}T10:00:00Z`,
    ingest_run_id: `0193bbbb-0000-7000-8000-00000000000${i}`,
    format: 'cyclonedx',
    spec_version: '1.5',
    component_count: 10 + i,
    newest: false,
    ...over,
  };
}

const s3 = sbom(3, { newest: true });
const s2 = sbom(2);
const s1 = sbom(1, { ingest_run_id: null });

const diff: SBOMDiff = {
  from: s2,
  to: s3,
  added: [{ purl_base: 'pkg:npm/express', name: 'express', versions: ['4.19.0'], licenses: ['MIT'] }],
  removed: [{ purl_base: 'pkg:npm/left-pad', name: 'left-pad', versions: ['1.0.0'], licenses: [] }],
  version_changed: [
    { purl_base: 'pkg:npm/lodash', name: 'lodash', from_versions: ['4.17.20'], to_versions: ['4.17.21'], from_licenses: ['MIT'], to_licenses: ['MIT'] },
  ],
  license_changed: [],
  unchanged: 7,
};

const lodashHistory: ComponentHistory = {
  purl_base: 'pkg:npm/lodash',
  name: 'lodash',
  first_seen: '2026-11-01T10:00:00Z',
  last_seen: '2026-11-03T10:00:00Z',
  present: true,
  versions: [
    { version: '4.17.20', first_seen: '2026-11-01T10:00:00Z', last_seen: '2026-11-02T10:00:00Z', sboms: 2, tracks: ['main'] },
    { version: '4.17.21', first_seen: '2026-11-03T10:00:00Z', last_seen: '2026-11-03T10:00:00Z', sboms: 1, tracks: ['main'] },
  ],
  sboms_held: 3,
  oldest_held: '2026-11-01T10:00:00Z',
};

function stub(list: SBOMListResponse, opts: { diffStatus?: number; components?: unknown[] } = {}) {
  mockFetch({
    loggedIn: true,
    appPages: { [APP_ID]: appPage(1, { id: APP_ID, name: 'Shop', slug: 'shop' }) },
    inventory: { components: opts.components ?? [] },
  });
  const inner = globalThis.fetch;
  const asked: string[] = [];
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const path = url.split('?')[0]!;
    const respond = (body: unknown, status = 200) =>
      Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'Content-Type': status === 200 ? 'application/json' : 'application/problem+json' } }));
    if (path.endsWith('/sboms/diff')) {
      asked.push(url);
      return opts.diffStatus ? respond({ title: 'Both SBOMs must belong to this application', status: opts.diffStatus }, opts.diffStatus) : respond(diff);
    }
    if (path.endsWith('/sboms')) {
      asked.push(url);
      return respond(list);
    }
    if (path.endsWith('/components/history')) {
      asked.push(url);
      return respond(lodashHistory);
    }
    return inner(input, init);
  });
  return asked;
}

async function openHistory() {
  renderApp(`/applications/${APP_ID}?tab=sbom`);
  await userEvent.click(await screen.findByRole('tab', { name: 'History' }));
  return screen.findByRole('region', { name: 'Upload history' });
}

describe('SBOM history', () => {
  it('lists the uploads, compares the newest two by default, and opens a package history', async () => {
    const asked = stub({ application: APP_ID, track: '', items: [s3, s2, s1], tracks: ['main'], truncated: false });
    const container = document.body;
    const region = await openHistory();

    const uploads = within(region).getByRole('table', { name: 'SBOM uploads' });
    const rows = within(uploads).getAllByRole('row');
    expect(rows).toHaveLength(4); // header and three uploads
    expect(within(rows[1]!).getByText('Current')).toBeInTheDocument();
    expect(within(rows[2]!).getByText('Earlier upload')).toBeInTheDocument();
    expect(within(rows[3]!).getByText('Removed')).toBeInTheDocument(); // the run is gone, said in words
    expect(within(rows[1]!).getByText('13')).toBeInTheDocument();

    // The newest against the one before it.
    expect(await within(region).findByTestId('sbom-diff-summary')).toHaveTextContent('1 added, 1 removed, 1 changed version, 0 changed licence, 7 unchanged.');
    expect(asked.some((u) => u.includes(`from=${s2.id}`) && u.includes(`to=${s3.id}`))).toBe(true);
    expect(within(region).getByRole('table', { name: 'Added packages' })).toHaveTextContent('express');
    expect(within(region).getByRole('table', { name: 'Removed packages' })).toHaveTextContent('None given');
    const changed = within(region).getByRole('table', { name: 'Version changed packages' });
    expect(changed).toHaveTextContent('4.17.20');
    expect(changed).toHaveTextContent('4.17.21');
    expect(within(region).queryByRole('table', { name: 'Licence changed packages' })).toBeNull();

    // Choosing another pair asks the API again.
    await userEvent.selectOptions(within(region).getByRole('combobox', { name: 'Compare from upload' }), s1.id);
    expect(asked.some((u) => u.includes(`from=${s1.id}`) && u.includes(`to=${s3.id}`))).toBe(true);

    // A package's history: first and last seen, the versions over time.
    await userEvent.click(within(region).getByRole('button', { name: 'History of lodash' }));
    const panel = await screen.findByRole('region', { name: /History of/ });
    expect(await within(panel).findByText(/First seen on or before/)).toBeInTheDocument();
    expect(within(panel).getByText(/It is in the current SBOM/)).toBeInTheDocument();
    expect(within(panel).getByText(/Read from 3 SBOMs held/)).toBeInTheDocument();
    expect(within(panel).getByRole('table', { name: 'Versions of lodash' })).toHaveTextContent('4.17.21');
    expect(asked.some((u) => u.includes('/components/history?purl_base=pkg%3Anpm%2Flodash'))).toBe(true);

    expect(await axe(container)).toHaveNoViolations();
  });

  it('says there is nothing to compare with one upload, and offers the tracks', async () => {
    const asked = stub({ application: APP_ID, track: '', items: [s3], tracks: ['main', 'staging'], truncated: false });
    const region = await openHistory();
    expect(await within(region).findByText(/Only one SBOM is held, so there is nothing to compare yet/)).toBeInTheDocument();
    expect(asked.some((u) => u.includes('/sboms/diff'))).toBe(false);
    await userEvent.selectOptions(within(region).getByRole('combobox', { name: 'Track' }), 'staging');
    expect(asked.some((u) => u.includes('/sboms?track=staging'))).toBe(true);
  });

  it('says so when no SBOM was uploaded', async () => {
    stub({ application: APP_ID, track: '', items: [], tracks: [], truncated: false });
    const region = await openHistory();
    expect(await within(region).findByText('No SBOM has been uploaded for this application yet.')).toBeInTheDocument();
  });

  it('says in the package inspector when the package was first and last seen', async () => {
    const asked = stub(
      { application: APP_ID, track: '', items: [s3], tracks: ['main'], truncated: false },
      {
        components: [
          { name: 'lodash', version: '4.17.21', purl: 'pkg:npm/lodash@4.17.21', type: 'npm', track: 'main', license: 'MIT', asset_id: 'asset-1', asset_name: 'shop', vulnerabilities: 1 },
        ],
      },
    );
    renderApp(`/applications/${APP_ID}?tab=sbom`);
    await userEvent.click(await screen.findByRole('button', { name: /pkg:npm\/lodash@4\.17\.21/ }));
    expect(await screen.findByTestId('package-seen')).toHaveTextContent(/First seen on or before .*last seen .*It is in the current SBOM\./);
    expect(asked.some((u) => u.includes('purl_base=pkg%3Anpm%2Flodash'))).toBe(true);
  });

  it('shows the refusal when the API will not compare', async () => {
    stub({ application: APP_ID, track: '', items: [s3, s2], tracks: ['main'], truncated: false }, { diffStatus: 404 });
    const region = await openHistory();
    expect(await within(region).findByText(/Could not compare the uploads/)).toBeInTheDocument();
  });
});
