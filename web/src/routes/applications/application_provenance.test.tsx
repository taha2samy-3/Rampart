import { screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { appPage, mockFetch, renderApp } from '@/test/helpers';
import { workflowLabel } from './ApplicationProvenanceSection';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const ID = '01a1e562-93be-7b79-9762-615a097742e9';
const page = appPage(9, { id: ID, slug: 'gh', name: 'gh' });

const rec = (over: Record<string, unknown> = {}) => ({
  id: '0193aa00-0000-7000-8000-000000000001',
  application_id: ID,
  bundle_sha256: 'a'.repeat(64),
  artifact_digest: 'sha256:09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e',
  artifact_name: 'gh_2.108.0_linux_amd64.tar.gz',
  level: 3,
  level_reason: 'signed by github.com/cli/cli/.github/workflows/deployment.yml, a reusable workflow the application trusts to build in isolation, on a GitHub-hosted runner',
  build_type: 'https://actions.github.io/buildtypes/workflow/v1',
  builder: 'https://github.com/cli/cli/.github/workflows/deployment.yml@refs/heads/trunk',
  build_config: 'https://github.com/cli/cli/.github/workflows/deployment.yml@refs/heads/trunk',
  source_repository: 'https://github.com/cli/cli',
  source_digest: '2f28d66fec4786d7e0fe6e549407932b73435b81',
  source_ref: 'refs/heads/trunk',
  runner_environment: 'github-hosted',
  invocation: 'https://github.com/cli/cli/actions/runs/1/attempts/1',
  issuer_org: 'sigstore.dev',
  signed_at: '2026-12-16T21:46:26Z',
  verified_at: '2026-12-23T05:00:00Z',
  submitted_by: 'user:ci@acme.example',
  ...over,
});

const section = async () => (await screen.findByRole('heading', { name: 'Build provenance (SLSA)' })).closest('section')!;

describe('application: build provenance (G3, D194)', () => {
  it('lists what the server verified, with the level its roots of trust gave, and a link to the bundle', async () => {
    mockFetch({ loggedIn: true, appPages: { [ID]: page }, provenance: { items: [rec(), rec({ id: '0193aa00-0000-7000-8000-000000000002', level: 1, runner_environment: 'self-hosted', level_reason: 'built on a "self-hosted" runner', artifact_name: '' })], configured: true, issuers: ['GitHub, Inc.', 'sigstore.dev'] } });
    renderApp(`/applications/${ID}`);
    const s = await section();
    const table = await within(s).findByRole('table', { name: 'Build provenance (SLSA)' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(2);
    const first = within(rows[0]!);
    expect(first.getByText('Build L3')).toBeInTheDocument();
    expect(first.getByText(/a reusable workflow the application trusts/)).toBeInTheDocument();
    expect(first.getByText('gh_2.108.0_linux_amd64.tar.gz')).toBeInTheDocument();
    expect(first.getByText('sha256:09e70fd99387')).toHaveAttribute('title', rec().artifact_digest);
    expect(first.getByText('cli/cli')).toBeInTheDocument();
    expect(first.getByText('trunk · 2f28d66')).toBeInTheDocument();
    expect(first.getByText('cli/cli · deployment.yml@trunk')).toHaveAttribute('title', rec().builder);
    expect(first.getByText('GitHub-hosted runner')).toBeInTheDocument();
    expect(first.getByRole('link', { name: 'Bundle' })).toHaveAttribute('href', `/api/v1/applications/${ID}/provenance/0193aa00-0000-7000-8000-000000000001/bundle`);
    const second = within(rows[1]!);
    expect(second.getByText('Build L1')).toBeInTheDocument();
    expect(second.getByText('runner: self-hosted')).toBeInTheDocument();
    expect(second.getByText('(no name)')).toBeInTheDocument();
    expect(within(s).queryByText(/Not configured/)).not.toBeInTheDocument();
    expect(await axe(s)).toHaveNoViolations();
  });

  it('says honestly when the server cannot verify, and when nothing was sent', async () => {
    mockFetch({ loggedIn: true, appPages: { [ID]: page } }); // the default: not configured, nothing kept
    renderApp(`/applications/${ID}`);
    const s = await section();
    expect(await within(s).findByRole('status')).toHaveTextContent('Not configured: this server has no trusted roots (provenance.trustedRoots)');
    expect(within(s).getByText('No verified provenance yet')).toBeInTheDocument();
    expect(within(s).getByText(new RegExp(`PUT /api/v1/applications/${ID}/provenance`))).toBeInTheDocument();
    expect(within(s).queryByRole('table')).not.toBeInTheDocument();
  });

  it('configured but empty: no "not configured" note', async () => {
    mockFetch({ loggedIn: true, appPages: { [ID]: page }, provenance: { items: [], configured: true, issuers: ['sigstore.dev'] } });
    renderApp(`/applications/${ID}`);
    const s = await section();
    expect(await within(s).findByText('No verified provenance yet')).toBeInTheDocument();
    expect(within(s).queryByRole('status')).not.toBeInTheDocument();
  });

  it('a failed read says so, not that nothing was built', async () => {
    mockFetch({ loggedIn: true, appPages: { [ID]: page } });
    const inner = globalThis.fetch;
    vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
      const path = typeof input === 'string' ? input : input instanceof URL ? input.pathname : input.url;
      if (path.endsWith('/provenance')) {
        return Promise.resolve(new Response(JSON.stringify({ title: 'Internal error', status: 500 }), { status: 500, headers: { 'Content-Type': 'application/problem+json' } }));
      }
      return inner(input, init);
    });
    renderApp(`/applications/${ID}`);
    const s = await section();
    expect(await within(s).findByText('The build provenance could not be loaded', undefined, { timeout: 4000 })).toBeInTheDocument();
    expect(within(s).queryByText('No verified provenance yet')).not.toBeInTheDocument();
  });
});

describe('workflowLabel', () => {
  it('shortens a GitHub workflow URI and leaves anything else as it is', () => {
    expect(workflowLabel('https://github.com/acme/build/.github/workflows/build.yml@refs/heads/main')).toBe('acme/build · build.yml@main');
    expect(workflowLabel('https://github.com/acme/build/.github/workflows/build.yml@refs/tags/v1.2.0')).toBe('acme/build · build.yml@v1.2.0');
    expect(workflowLabel('https://github.com/acme/build/.github/workflows/build.yml')).toBe('acme/build · build.yml');
    expect(workflowLabel('https://gitlab.com/acme/build')).toBe('https://gitlab.com/acme/build');
    expect(workflowLabel('')).toBe('');
  });
});
