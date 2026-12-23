import { screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import type { RunningImage } from '@/api/types';
import { appPage, finding, mockFetch, renderApp } from '@/test/helpers';
import { commitUrl, repositoryLabel, workloadKey } from './build';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const ID = '01a1e562-93be-7b79-9762-615a097742e9';
const COMMIT = '2f28d66fec4786d7e0fe6e549407932b73435b81';
const image = (over: Partial<RunningImage> = {}): RunningImage => ({
  workload: { cluster: 'prod', namespace: 'payments', apiVersion: 'apps/v1', kind: 'Deployment', name: 'checkout' },
  container: 'web', reference: 'ghcr.io/acme/checkout:2.1', digest: `sha256:${'ab'.repeat(32)}`, pods: 3, source: 'in-cluster',
  first_seen: '2026-12-20T10:00:00Z', seen_at: '2026-12-23T10:00:00Z',
  build: { verified: true, level: 3, repository: 'https://github.com/acme/checkout', commit: COMMIT, at: '2026-12-20T09:00:00Z' },
  ...over,
});

const openApp = async (running?: Parameters<typeof mockFetch>[0]['running']) => {
  mockFetch({ loggedIn: true, role: 'viewer', appPages: { [ID]: appPage(9, { id: ID, slug: 'checkout', name: 'Checkout' }) }, running });
  renderApp(`/applications/${ID}`);
  return (await screen.findByRole('heading', { name: 'Running in the cluster' })).closest('section')!;
};

describe('what runs of an application (D238)', () => {
  it('names the workload, the image, and the commit with who says so', async () => {
    const s = await openApp({ configured: true, items: [
      image(),
      image({ container: 'job', pods: 1, build: { verified: false, repository: 'git@gitlab.example.com:pay/report.git', commit: 'c0ffee1234', at: '2026-12-20T09:00:00Z' } }),
      image({ container: 'cache', reference: 'redis:7', digest: undefined, build: undefined }),
    ] });
    const [, signed, claimed, unknown] = within(await within(s).findByRole('table')).getAllByRole('row');
    expect(signed).toHaveTextContent('Deployment in payments, prod');
    expect(signed).toHaveTextContent('3 pods');
    expect(signed).toHaveTextContent('Verified signature, Build L3');
    expect(within(signed!).getByRole('link', { name: '2f28d66' })).toHaveAttribute('href', `https://github.com/acme/checkout/commit/${COMMIT}`);
    expect(claimed).toHaveTextContent('gitlab.example.com/pay/report c0ffee1');
    expect(claimed).toHaveTextContent('1 pod');
    expect(claimed).toHaveTextContent('Said by the upload, not signed');
    expect(claimed).not.toHaveTextContent('Verified');
    expect(within(claimed!).queryByRole('link')).not.toBeInTheDocument();
    expect(unknown).toHaveTextContent('digest not known');
    expect(unknown).toHaveTextContent('Not known: no provenance and no upload names this digest');
    expect(within(s).queryByText(/There are more/)).not.toBeInTheDocument();
    expect(await axe(s)).toHaveNoViolations();
  });

  it('does not call an application stopped when nothing reads the pods', async () => {
    const s = await openApp();
    expect(await within(s).findByText(/Not configured: no ClusterScanSource reads the pods/)).toBeInTheDocument();
    expect(within(s).queryByRole('table')).not.toBeInTheDocument();
  });

  it('says how an image comes to belong to the application when none does', async () => {
    const s = await openApp({ configured: true, items: [] });
    expect(await within(s).findByText(/rampart\.aspm\.dev\/application: checkout/)).toBeInTheDocument();
    expect(within(s).queryByText(/Not configured/)).not.toBeInTheDocument();
  });

  it('says that there are more', async () => {
    const s = await openApp({ configured: true, more: true, items: [image()] });
    expect(await within(s).findByText('The first 1 are shown. There are more.')).toBeInTheDocument();
  });

  it('a failed read is not an empty one', async () => {
    const s = await openApp('error');
    expect(await within(s).findByText('What runs in the cluster could not be loaded', undefined, { timeout: 4000 })).toBeInTheDocument();
    expect(within(s).queryByText(/Not configured/)).not.toBeInTheDocument();
  });
});

const openFinding = async (running: Parameters<typeof mockFetch>[0]['running']) => {
  mockFetch({ loggedIn: true, role: 'viewer', findings: [finding(1)], running });
  renderApp('/findings?sel=f-1');
  const insp = await screen.findByRole('complementary', { name: 'Finding details' });
  await within(insp).findByRole('heading', { name: 'Reported by' });
  return insp;
};

describe('where a finding runs (D238)', () => {
  it('names the workloads and the commit', async () => {
    const insp = await openFinding({ configured: true, items: [image()] });
    const s = (await within(insp).findByRole('heading', { name: 'Runs in' })).closest('section')!;
    expect(within(s).getByText('prod/payments/Deployment/checkout')).toBeInTheDocument();
    expect(s).toHaveTextContent('ghcr.io/acme/checkout:2.1, 3 pods');
    expect(within(s).queryByText(/^And/)).not.toBeInTheDocument();
    expect(await axe(s)).toHaveNoViolations();
  });

  it('shows five and counts the rest', async () => {
    const items = Array.from({ length: 7 }, (_, i) => image({ container: `c${i}` }));
    const insp = await openFinding({ configured: true, items });
    expect(await within(insp).findByText('And 2 more places.')).toBeInTheDocument();
    expect(within(insp).getAllByText('prod/payments/Deployment/checkout')).toHaveLength(5);
  });

  it('does not say that it runs nowhere: another cluster may run it', async () => {
    const insp = await openFinding({ configured: true, items: [] });
    await within(insp).findByText('No scan has reported this finding.');
    expect(within(insp).queryByText('Runs in')).not.toBeInTheDocument();
  });

  it('says that the read failed', async () => {
    const insp = await openFinding('error');
    expect(await within(insp).findByText('Where this runs could not be loaded.')).toBeInTheDocument();
  });
});

describe('the names and addresses of a build', () => {
  it('shortens a repository in every way it is written', () => {
    for (const r of ['https://github.com/acme/shop', 'https://github.com/acme/shop.git', 'git@github.com:acme/shop.git', 'ssh://git@github.com/acme/shop/', 'github.com/acme/shop']) expect(repositoryLabel(r)).toBe('acme/shop');
    expect(repositoryLabel('ssh://git@git.example.com:2222/a/b/c.git')).toBe('git.example.com/a/b/c');
    expect(repositoryLabel('shop')).toBe('shop');
  });

  it('makes an address of GitHub only, and never of what an upload may have made up', () => {
    const at = '2026-12-20T09:00:00Z';
    const url = (repository: string, commit = COMMIT) => commitUrl({ verified: false, repository, commit, at });
    expect(url('git@github.com:acme/shop.git')).toBe(`https://github.com/acme/shop/commit/${COMMIT}`);
    for (const r of ['javascript:alert(1)//github.com/a/b', 'https://github.com.evil.example/a/b', 'https://evil.example/github.com/a/b', 'https://github.com/a/b/../../c', 'https://x@evil.example:github.com/a/b', '']) expect(url(r)).toBeUndefined();
    expect(url('https://github.com/a/b', '../../settings')).toBeUndefined();
    expect(url('https://github.com/a/b', '')).toBeUndefined();
  });

  it('leaves out a namespace that is not there', () => {
    expect(workloadKey({ cluster: 'c', apiVersion: 'v1', kind: 'Node', name: 'n' })).toBe('c/Node/n');
  });
});
