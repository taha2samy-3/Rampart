import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import type { ClusterSourceItem } from '@/api/types';
import { mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const source = (over: Partial<ClusterSourceItem> = {}): ClusterSourceItem => ({
  name: 'in-cluster-scanners', cluster: 'prod', interval: '5m0s', checked_at: '2026-12-23T10:00:00Z',
  resources: [
    { resource: 'vulnerabilityreports.reports.example.com', parser: 'tool', workloads: 12, reports: 31, read_at: '2026-12-23T09:00:00Z' },
    { resource: 'auditreports.reports.example.com', parser: 'tool', workloads: 0, reports: 0, reason: 'NotInCluster' },
  ],
  ...over,
});

async function open(scenario: Parameters<typeof mockFetch>[0]) {
  mockFetch({ loggedIn: true, role: 'viewer', ...scenario });
  const view = renderApp('/ingestion');
  await userEvent.click(await screen.findByRole('tab', { name: 'From the cluster' }));
  return view;
}

describe('the reports read in the cluster (D236)', () => {
  it('says what a ClusterScanSource is when there is none', async () => {
    const { container } = await open({});
    expect(await screen.findByText('No reports are read in a cluster')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('shows what each resource gave the tenant, and why one is not read', async () => {
    const { container } = await open({ clusterSources: [source()] });
    const table = await screen.findByRole('table', { name: 'in-cluster-scanners' });
    const [, read, missing] = within(table).getAllByRole('row');
    expect(within(read!).getAllByRole('cell').map((c) => c.textContent)).toEqual(expect.arrayContaining(['12', '31', 'Read']));
    expect(missing).toHaveTextContent('The tool may not be installed');
    expect(screen.getByText(/Cluster prod, looked at every 5m\./)).toBeInTheDocument();
    expect(screen.getByText('kubectl describe clusterscansource in-cluster-scanners')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('says why a whole source is not read, and does not call its resources read', async () => {
    await open({ clusterSources: [source({ reason: 'AnotherCluster', resources: [{ resource: 'a.example.com', parser: 'tool', workloads: 1, reports: 1 }] })] });
    expect(await screen.findByText(/not the cluster that was read under this name before/)).toBeInTheDocument();
    expect(screen.queryByText('Read')).not.toBeInTheDocument();
  });

  it('names a reason it does not know, and asks for no details when all is well', async () => {
    await open({ clusterSources: [source({ interval: '1h0m0s', reason: 'Melted', resources: [] }), source({ name: 'fine', resources: [] })] });
    expect(await screen.findByText('Not read: Melted.')).toBeInTheDocument();
    expect(screen.getByText(/every 1h\./)).toBeInTheDocument();
    expect(screen.queryByText('kubectl describe clusterscansource fine')).not.toBeInTheDocument();
  });

  it('says that the pods are read too, or why they are not (D238)', async () => {
    await open({ clusterSources: [source({ running_images: true }), source({ name: 'refused', running_images: true, running_reason: 'Forbidden', resources: [] }), source({ name: 'reports-only' })] });
    expect(await screen.findAllByText(/^The pods are read too/)).toHaveLength(1);
    expect(screen.getByText(/^The pods are not read.*The server is not allowed to read this\./)).toBeInTheDocument();
    expect(screen.getByText('kubectl describe clusterscansource refused')).toBeInTheDocument();
  });

  it('says that loading failed, and tries again', async () => {
    await open({ clusterSourcesFail: true });
    expect(await screen.findByText('What is read in the cluster could not be loaded')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /retry|again/i })).toBeInTheDocument();
  });

  it('goes back to the runs', async () => {
    await open({ clusterSources: [source()] });
    await screen.findByRole('table', { name: 'in-cluster-scanners' });
    await userEvent.click(screen.getByRole('tab', { name: 'Runs' }));
    expect(screen.queryByRole('table', { name: 'in-cluster-scanners' })).not.toBeInTheDocument();
  });
});
