import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { axe } from 'vitest-axe';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ApplicationFreshness, FreshnessAnalyzer } from '@/api/types';
import { appPage, mockFetch, renderApp } from '@/test/helpers';
import { checkState } from './PackageCheck';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const APP_ID = '01931f6a-0000-7000-8000-000000000001';
const sbom = { at: '2026-11-20T04:00:00Z', components: 240 };
const osv = (over: Partial<ApplicationFreshness['feeds'][number]> = {}) => ({ name: 'osv', display_name: 'OSV', status: 'success' as const, last_sync: '2026-11-20T03:00:00Z', ...over });
const analyzer = (state: FreshnessAnalyzer['state'], over: Partial<FreshnessAnalyzer> = {}): FreshnessAnalyzer => ({ name: 'native-matcher', kind: 'sbom', state, findings: 0, created: 0, closed: 0, ...over });
const pkg = (over: Record<string, unknown> = {}) => ({ ref: 'r', name: 'lodash', version: '4.17.0', purl: 'pkg:npm/lodash@4.17.0', vulnerabilities: 0, asset_id: 'a', asset_name: 'shop', ...over });

function open(body: Partial<ApplicationFreshness>, tab: 'cves' | 'sbom' = 'cves', components: unknown[] = [pkg()], status = 200) {
  mockFetch({ loggedIn: true, appPages: { [APP_ID]: appPage(1, { id: APP_ID, name: 'Shop', slug: 'shop' }) }, inventory: { components } });
  const inner = globalThis.fetch;
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url.includes('/freshness')) return Promise.resolve(new Response(JSON.stringify({ feeds: [osv()], analyzers: [], ...body }), { status, headers: { 'Content-Type': status === 200 ? 'application/json' : 'application/problem+json' } }));
    return inner(input, init);
  });
  return renderApp(`/applications/${APP_ID}?tab=${tab}`);
}
const table = () => screen.findByRole('table', { name: 'Are the packages checked?' });
const row = (t: HTMLElement, name: string | RegExp) => within(t).getByText(name).closest('tr')!;

describe('whether the packages were compared', () => {
  it.each([
    ['done', { sbom, analyzers: [analyzer('completed')] }],
    ['done', { sbom, analyzers: [analyzer('failed'), analyzer('completed', { kind: 'external', name: 'x' })] }],
    ['noSbom', { analyzers: [] }],
    ['noAnalyzer', { sbom, analyzers: [] }],
    ['running', { sbom, analyzers: [analyzer('running'), analyzer('no_data')] }],
    ['running', { sbom, analyzers: [analyzer('pending')] }],
    ['noData', { sbom, analyzers: [analyzer('no_data')] }],
    ['failed', { sbom, analyzers: [analyzer('timed_out')] }],
    ['failed', { sbom, analyzers: [analyzer('failed'), analyzer('not_analysed')] }],
    ['waiting', { sbom, analyzers: [analyzer('not_analysed')] }],
    ['notApplicable', { sbom, analyzers: [analyzer('not_applicable')] }],
  ] as const)('is %s', (want, data) => {
    expect(checkState(data as unknown as ApplicationFreshness)).toBe(want);
  });
});

describe('the table on the CVEs tab', () => {
  // What the first real installation showed: 240 packages, no CVE, and nothing on the page that said why.
  it('says that nothing compares the packages when no analyzer is installed, and leads to where one is', async () => {
    const { container } = open({ sbom, feeds: [osv({ status: 'queued', last_sync: undefined })] });
    const t = await table();
    expect(screen.getByText(/nothing compares them with known vulnerabilities, so none can show\. What is listed below comes from scanner reports\./)).toBeInTheDocument();
    expect(within(row(t, 'List of packages')).getByText('240 packages, from the newest SBOM')).toBeInTheDocument();
    expect(within(row(t, 'Vulnerability database (OSV)')).getByText('Waiting for its turn to load')).toBeInTheDocument();
    expect(within(row(t, 'Vulnerability database (OSV)')).getByRole('link', { name: 'Open Feeds' })).toHaveAttribute('href', '/feeds');
    expect(within(row(t, 'Comparison')).getByText('No analyzer is installed')).toBeInTheDocument();
    expect(within(row(t, 'Comparison')).getByRole('link', { name: 'Open Analyzers' })).toHaveAttribute('href', '/parsers?tab=analyzers');
    expect(await axe(container)).toHaveNoViolations();
  });

  it('says what was compared and how much was found', async () => {
    open({ sbom, analyzers: [analyzer('completed', { findings: 7, last_analysed_at: '2026-11-20T04:10:00Z' }), analyzer('failed', { kind: 'external', name: 'other', error: 'connection refused' })] });
    const t = await table();
    expect(screen.getByText('The 240 packages were compared with known vulnerabilities. 7 were found.')).toBeInTheDocument();
    expect(within(row(t, 'Comparison by native-matcher')).getByText('Done, 7 found')).toBeInTheDocument();
    expect(within(row(t, 'Comparison by other')).getByText('connection refused')).toBeInTheDocument();
    expect(within(row(t, 'Vulnerability database (OSV)')).getByText('Loaded')).toBeInTheDocument();
  });

  it('does not add up what two analyzers found, because both may have found the same', async () => {
    open({ sbom, analyzers: [analyzer('completed', { findings: 5 }), analyzer('completed', { kind: 'external', name: 'other', findings: 3 })] });
    const t = await table();
    expect(within(t.closest('section')!).getByText('The 240 packages were compared with known vulnerabilities.')).toBeInTheDocument();
    expect(within(row(t, 'Comparison by native-matcher')).getByText('Done, 5 found')).toBeInTheDocument();
    expect(within(row(t, 'Comparison by other')).getByText('Done, 3 found')).toBeInTheDocument();
    expect(screen.queryByText(/8 were found/)).toBeNull();
  });

  it('says none was found only when the comparison was made', async () => {
    open({ sbom, analyzers: [analyzer('completed')] });
    expect(await screen.findByText('The 240 packages were compared with known vulnerabilities. None was found.')).toBeInTheDocument();
  });

  it('does not take a comparison with an empty database for an answer', async () => {
    open({ sbom, analyzers: [analyzer('no_data')], feeds: [osv({ status: 'error', last_sync: undefined, error: 'status 403' })] });
    const t = await table();
    expect(within(t.closest('section')!).getByText(/^The database of known vulnerabilities is not loaded\./)).toBeInTheDocument();
    expect(within(row(t, 'Vulnerability database (OSV)')).getByText('status 403')).toBeInTheDocument();
    expect(within(row(t, 'Comparison by native-matcher')).getByText(/Ran before the vulnerability database was loaded/)).toBeInTheDocument();
    expect(screen.queryByText(/None was found/)).toBeNull();
  });

  it('leaves the database out for a service that has its own', async () => {
    open({ sbom, analyzers: [analyzer('completed', { kind: 'external', name: 'trivy' })] });
    expect(within(await table()).queryByText('Vulnerability database (OSV)')).toBeNull();
  });

  it('asks for an SBOM when there is none', async () => {
    open({});
    expect(await screen.findByText(/There is no list of packages to compare/)).toBeInTheDocument();
  });

  it('says so when it cannot tell', async () => {
    open({ title: 'x' } as never, 'cves', [pkg()], 503);
    expect(await screen.findByText('Whether the packages were checked could not be loaded', undefined, { timeout: 8000 })).toBeInTheDocument();
  }, 12000);
});

describe('the packages of the SBOM', () => {
  it('does not promise "none open" for packages nobody compared', async () => {
    open({ sbom }, 'sbom');
    const t = await screen.findByRole('table', { name: 'Application packages table' });
    expect(await within(t).findByText('Not compared')).toBeInTheDocument();
    expect(within(t).queryByText('None open')).toBeNull();
    expect(screen.getAllByRole('link', { name: 'Open Analyzers' }).length).toBe(2); // here, and in the table of the CVEs tab, which is hidden
    await userEvent.click(within(t).getByRole('button', { name: /lodash/ }));
    expect(await screen.findByText(/Nothing has compared this package with known vulnerabilities yet/)).toBeInTheDocument();
  });

  it('says none is open once they were compared', async () => {
    open({ sbom, analyzers: [analyzer('completed')] }, 'sbom');
    const t = await screen.findByRole('table', { name: 'Application packages table' });
    expect(await within(t).findByText('None open')).toBeInTheDocument();
  });

  it('believes a scanner whose report named a package', async () => {
    open({ sbom }, 'sbom', [pkg({ vulnerabilities: 2 }), pkg({ ref: 's', name: 'axios', purl: 'pkg:npm/axios@1.0.0' })]);
    const t = await screen.findByRole('table', { name: 'Application packages table' });
    expect(await within(t).findByText('2 open')).toBeInTheDocument();
    expect(within(t).getByText('None open')).toBeInTheDocument();
  });
});
