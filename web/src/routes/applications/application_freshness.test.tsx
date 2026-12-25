import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { axe } from 'vitest-axe';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { appPage, mockFetch, renderApp } from '@/test/helpers';
import type { ApplicationFreshness } from '@/api/types';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const APP_ID = '01931f6a-0000-7000-8000-000000000001';

const sampleFreshness: ApplicationFreshness = {
  sbom: {
    at: '2026-11-20T04:00:00Z',
    components: 42,
  },
  rescored_at: '2026-11-20T05:30:00Z',
  analyzers: [
    {
      name: 'built-in-matcher',
      kind: 'sbom',
      scope: 'cluster',
      state: 'completed',
      last_analysed_at: '2026-11-20T04:30:00Z',
      findings: 5,
      created: 5,
      closed: 0,
    },
    {
      name: 'sonatype-oss-index',
      kind: 'external',
      scope: 'cluster',
      state: 'running',
      in_progress_since: '2026-11-20T06:15:00Z',
      findings: 0,
      created: 0,
      closed: 0,
    },
    {
      name: 'custom-analyzer',
      kind: 'external',
      scope: 'tenant',
      state: 'failed',
      error: 'dial tcp 10.0.0.5:50051: connection refused',
      findings: 1,
      created: 1,
      closed: 0,
    },
  ],
  feeds: [
    {
      name: 'cisa_kev',
      display_name: 'CISA KEV',
      status: 'success',
      last_sync: '2026-11-20T05:30:00Z',
    },
    {
      name: 'first_epss',
      display_name: 'FIRST EPSS',
      status: 'success',
      last_sync: '2026-11-20T05:00:00Z',
    },
  ],
};

function stubFreshness(body: unknown, status = 200) {
  mockFetch({
    loggedIn: true,
    appPages: {
      [APP_ID]: appPage(1, { id: APP_ID, name: 'Fresh App', slug: 'fresh-app' }),
    },
    inventory: { components: [] },
  });
  const inner = globalThis.fetch;
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url.includes('/freshness')) {
      return Promise.resolve(
        new Response(JSON.stringify(body), {
          status,
          headers: { 'Content-Type': status === 200 ? 'application/json' : 'application/problem+json' },
        })
      );
    }
    return inner(input, init);
  });
}

const openAnalyzers = async () => userEvent.click(await screen.findByRole('tab', { name: 'Analyzers' }));
const row = (table: HTMLElement, name: string) => within(table).getByText(name).closest('tr')!;

describe('the analyzers of an application', () => {
  it('says how each analyzer stands, and what the finished ones found', async () => {
    stubFreshness(sampleFreshness);
    const { container } = renderApp(`/applications/${APP_ID}?tab=sbom`);
    expect(await screen.findByText(/^The newest SBOM is from .* and lists 42 packages\.$/)).toBeInTheDocument();

    await openAnalyzers();
    const table = await screen.findByRole('table', { name: 'Vulnerability analyzers' });
    expect(within(row(table, 'built-in-matcher')).getByText('Done')).toBeInTheDocument();
    expect(within(row(table, 'built-in-matcher')).getAllByText('5')).toHaveLength(2); // found and new
    expect(within(row(table, 'built-in-matcher')).getByText('0')).toBeInTheDocument();

    expect(within(row(table, 'sonatype-oss-index')).getByText('Running')).toBeInTheDocument();
    expect(within(row(table, 'sonatype-oss-index')).getByText(/^since /)).toBeInTheDocument();
    expect(within(row(table, 'sonatype-oss-index')).getByText('Never')).toBeInTheDocument();
    expect(within(row(table, 'sonatype-oss-index')).queryByText('0')).toBeNull(); // nothing is counted before it is done

    expect(within(row(table, 'custom-analyzer')).getByText('Failed')).toBeInTheDocument();
    expect(within(row(table, 'custom-analyzer')).getByText(/connection refused/)).toBeInTheDocument();
    expect(within(row(table, 'custom-analyzer')).queryByText('1')).toBeNull();

    const feeds = screen.getByRole('table', { name: 'Vulnerability data' });
    expect(within(row(feeds, 'CISA KEV')).getByText('Synced')).toBeInTheDocument();
    expect(within(feeds).getByText('FIRST EPSS')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('tells of a failed analyzer beside the packages, and leads to it', async () => {
    stubFreshness({ ...sampleFreshness, analyzers: [...sampleFreshness.analyzers, { ...sampleFreshness.analyzers[2]!, name: 'slow', state: 'timed_out', error: undefined }] });
    renderApp(`/applications/${APP_ID}?tab=sbom`);
    expect(await screen.findByText(/2 analyzers failed\./)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'See the analyzers' }));
    expect(within(row(await screen.findByRole('table', { name: 'Vulnerability analyzers' }), 'slow')).getByText('Took too long')).toBeInTheDocument();
  });

  it('says nothing of failures when there are none', async () => {
    stubFreshness({ ...sampleFreshness, analyzers: sampleFreshness.analyzers.slice(0, 2) });
    renderApp(`/applications/${APP_ID}?tab=sbom`);
    await screen.findByText(/lists 42 packages/);
    expect(screen.queryByRole('button', { name: 'See the analyzers' })).toBeNull();
  });

  it('says so when no SBOM has been uploaded', async () => {
    stubFreshness({ feeds: sampleFreshness.feeds, analyzers: [] });
    renderApp(`/applications/${APP_ID}?tab=sbom`);
    expect(await screen.findByText('No SBOM has been uploaded for this application yet.')).toBeInTheDocument();
    await openAnalyzers();
    expect(await screen.findByText('An analyzer needs an SBOM to work on.')).toBeInTheDocument();
  });

  it('shows the error when the state cannot be loaded', async () => {
    stubFreshness({ title: 'Internal Server Error', status: 500 }, 500);
    renderApp(`/applications/${APP_ID}?tab=sbom`);
    await openAnalyzers();
    expect(await screen.findByText('The state of the analyzers could not be loaded', undefined, { timeout: 5000 })).toBeInTheDocument();
  });
});
