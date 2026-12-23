import { screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { app, appPage, mockFetch, renderApp, run } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const HOST = 'db-01.acme.internal';

describe('applications that are a machine (AB6, D207)', () => {
  it('says in the list which machine a row is, and where it runs', async () => {
    mockFetch({ loggedIn: true, apps: [app(1, { name: 'Payments DB', type: 'machine', hostname: HOST, environment: 'production' }), app(2, { name: 'Legacy' })] });
    renderApp('/applications');
    const row = (await screen.findByText('Payments DB')).closest('tr')!;
    expect(within(row).getByText(/^machine db-01\.acme\.internal, Production/)).toBeInTheDocument();
    expect(within(screen.getByText('Legacy').closest('tr')!).queryByText(/machine/)).not.toBeInTheDocument();
  });

  it('says in the settings which machine it is, and not a branch', async () => {
    const context = {
      business_criticality: 'high', internet_facing: false, data_classification: [], compensating_controls: [], lifecycle: 'production',
      type: 'machine', hostname: HOST, environment: '', managed_by: 'crd',
    };
    mockFetch({ loggedIn: true, role: 'admin', appPages: { 'app-1': appPage(1, { context }) } });
    renderApp('/applications/app-1?tab=settings');
    const section = await screen.findByTestId('app-settings-section');
    expect(within(section).getByText(`Machine ${HOST}`)).toBeInTheDocument();
    expect(within(section).queryByText(/^Branch/)).not.toBeInTheDocument();
  });

  it('names the machine of a run in the list and in its details, with no branch', async () => {
    mockFetch({ loggedIn: true, runs: [[run(1, { track: 'default', context: { hostname: HOST } })]] });
    const { container } = renderApp('/ingestion?sel=00000001-aaaa-bbbb-cccc-000000000000');
    const grid = await screen.findByRole('grid', { name: 'Ingest runs' });
    expect(await within(grid).findByText(HOST)).toBeInTheDocument();
    const insp = await screen.findByRole('complementary', { name: 'Run details' });
    expect(await within(insp).findByText('Machine')).toBeInTheDocument();
    expect(within(insp).getByText(HOST)).toBeInTheDocument();
    expect(within(insp).queryByText('Branch')).not.toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });
});
