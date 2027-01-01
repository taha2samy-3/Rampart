import { screen } from '@testing-library/react';
import { axe } from 'vitest-axe';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { appPage, mockFetch, renderApp } from '@/test/helpers';
import type { ApplicationScanSourcesResponse } from '@/api/types';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const APP_ID = '01931f6a-0000-7000-8000-000000000001';

const sampleSources: ApplicationScanSourcesResponse = {
  total: 2,
  sources: [
    {
      id: 'src-1',
      name: 'checkout-ci',
      type: 'upload',
      scanner_family: 'semgrep',
      categories: ['sast', 'sca'],
      auth_type: 'multi',
      active: true,
      created_at: '2026-11-20T01:00:00Z',
      total_runs: 14,
      last_scan_at: '2026-11-22T10:00:00Z',
    },
    {
      id: 'src-2',
      name: 'dast-scheduled',
      type: 'ci',
      categories: ['dast'],
      auth_type: 'token',
      active: false,
      created_at: '2026-11-19T01:00:00Z',
      disabled_at: '2026-11-21T01:00:00Z',
      total_runs: 3,
      last_scan_at: '2026-11-20T12:00:00Z',
    },
  ],
};

function stubSources(body: unknown, status = 200) {
  mockFetch({
    loggedIn: true,
    appPages: {
      [APP_ID]: appPage(1, { id: APP_ID, name: 'Checkout Service', slug: 'checkout-service', branch: 'main' }),
    },
    inventory: { components: [] },
  });
  const inner = globalThis.fetch;
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url.includes('/sources')) {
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

describe('Application Sources & Pipelines Tab', () => {
  it('renders populated scan sources table with live API data and badges', async () => {
    stubSources(sampleSources);
    const { container } = renderApp(`/applications/${APP_ID}?tab=sources`);

    expect(await screen.findByRole('heading', { name: 'Sources' })).toBeInTheDocument();

    // Source 1 checks
    expect(screen.getByText('checkout-ci')).toBeInTheDocument();
    expect(screen.getAllByText('semgrep')[0]).toBeInTheDocument();
    expect(screen.getByText('Token or OIDC')).toBeInTheDocument();
    expect(screen.getByText('On')).toBeInTheDocument();
    expect(screen.getByText('14')).toBeInTheDocument();
    expect(screen.getByText(/^sast, sca/)).toBeInTheDocument();

    // Source 2 checks
    expect(screen.getByText('dast-scheduled')).toBeInTheDocument();
    expect(screen.getByText('CI')).toBeInTheDocument();
    expect(screen.getByText('Switched off')).toBeInTheDocument();
    expect(screen.getAllByText('3').length).toBeGreaterThanOrEqual(1);

    // Accessibility check
    const results = await axe(container);
    expect(results).toHaveNoViolations();
  });

  it('renders honest zero-mock empty state with snippet tabs when no sources exist', async () => {
    stubSources({ sources: [], total: 0 });
    renderApp(`/applications/${APP_ID}?tab=sources`);

    expect(await screen.findByText('No source yet')).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Resource' })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Helm values' })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Upload from CI' })).toBeInTheDocument();

    // Contains app slug in snippets
    expect(screen.getAllByText(/checkout-service-ci/i).length).toBeGreaterThanOrEqual(1);

    // What people copy is what the server takes: the upload address, the parser by name, and a GitHub rule by the ids
    const code = Array.from(document.querySelectorAll('pre'), (x) => x.textContent ?? '');
    expect(code).toHaveLength(3);
    expect(code[2]).toContain('rampart upload results.sarif --parser sarif');
    expect(code[2]).toContain(`${window.location.origin}/ingest/v1/reports`);
    expect(code[2]).not.toContain('/api/v1/ingest');
    for (const resource of code.slice(0, 2)) {
      expect(resource).toContain('provider: github');
      expect(resource).toContain('repository_id:');
      expect(resource).toContain('repository_owner_id:');
      expect(resource).not.toMatch(/\brepository:/);
    }
  });

  it('shell-quotes untrusted branch names in the CI upload snippet', async () => {
    const evilBranch = "main$(id)'x";
    mockFetch({
      loggedIn: true,
      appPages: {
        [APP_ID]: appPage(1, { id: APP_ID, name: 'Checkout Service', slug: 'checkout-service', branch: evilBranch }),
      },
      inventory: { components: [] },
    });
    const inner = globalThis.fetch;
    vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/sources')) {
        return Promise.resolve(new Response(JSON.stringify({ sources: [], total: 0 }), { status: 200, headers: { 'Content-Type': 'application/json' } }));
      }
      return inner(input, init);
    });
    renderApp(`/applications/${APP_ID}?tab=sources`);
    expect(await screen.findByText('No source yet')).toBeInTheDocument();
    const ci = Array.from(document.querySelectorAll('pre'), (x) => x.textContent ?? '')[2] ?? '';
    expect(ci).toContain("--branch 'main$(id)'\\''x'");
    expect(ci).toContain("-F 'branch=main$(id)'\\''x'");
  });

  it('renders problem message when sources fetch fails', async () => {
    stubSources({ title: 'Internal Server Error', status: 500 }, 500);
    renderApp(`/applications/${APP_ID}?tab=sources`);

    expect(await screen.findByText('The sources could not be loaded')).toBeInTheDocument();
  });
});
