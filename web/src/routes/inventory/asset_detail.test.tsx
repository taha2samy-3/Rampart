import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const APP = '01a1e562-93be-7b79-9762-615a097742e5';
const asset = {
  id: '01a1e562-0000-7000-8000-0000000000a1', name: 'registry.acme.example/shop', kind: 'image', application_id: APP, application_name: 'Shop',
  critical_findings: 1, high_findings: 2, medium_findings: 0, low_findings: 0, total_findings: 3, component_count: 1240, last_seen_at: new Date(Date.now() - 2 * 86_400_000).toISOString(),
};

type Role = 'viewer' | 'triager' | 'maintainer' | 'admin';
async function open(over: Record<string, unknown> = {}, role: Role = 'triager', answer: { status: number; body: unknown } = { status: 202, body: { queued: 2 } }) {
  mockFetch({ loggedIn: true, role, inventory: { assets: [{ ...asset, ...over }], components: [] } });
  const inner = globalThis.fetch;
  const asked: string[] = [];
  vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url.endsWith('/analyze') && init?.method === 'POST') {
      asked.push(url);
      return Promise.resolve(new Response(JSON.stringify(answer.body), { status: answer.status, headers: { 'Content-Type': answer.status < 300 ? 'application/json' : 'application/problem+json' } }));
    }
    return inner(input, init);
  });
  const { container } = renderApp('/inventory');
  await userEvent.click(within(await screen.findByRole('table', { name: 'Assets table' })).getByRole('button', { name: asset.name }));
  return { asked, container, pane: await screen.findByRole('complementary', { name: 'Asset' }) };
}

// The server had the SBOM, the VEX and a new analysis of one asset, and no screen offered them (D249).
describe('one asset of the inventory', () => {
  it('says what it is, what is open on it, and offers its files', async () => {
    const { pane, container } = await open();
    expect(within(pane).getByText('Image')).toBeInTheDocument();
    expect(within(pane).getByRole('link', { name: 'Shop' })).toHaveAttribute('href', `/applications/${APP}`);
    expect(within(pane).getByText('2 days ago')).toBeInTheDocument();
    expect(within(pane).getByText('1,240')).toBeInTheDocument();
    expect(within(pane).getByText('Critical')).toBeInTheDocument();
    expect(within(pane).queryByText('Medium')).toBeNull(); // a band with none is not listed
    const at = `/api/v1/assets/${asset.id}`;
    const files = { 'SBOM as CycloneDX': 'sbom?format=cyclonedx', 'SBOM as SPDX': 'sbom?format=spdx', 'Decisions as OpenVEX': 'vex?format=openvex', 'Decisions as CycloneDX VEX': 'vex?format=cyclonedx' };
    for (const [name, href] of Object.entries(files)) {
      const link = within(pane).getByRole('link', { name });
      expect(link).toHaveAttribute('href', `${at}/${href}`);
      expect(link).toHaveAttribute('download');
    }
    expect(await axe(container)).toHaveNoViolations();
  });

  it('analyses the asset again and says how much was queued', async () => {
    const { pane, asked } = await open();
    await userEvent.click(within(pane).getByRole('button', { name: 'Analyse now' }));
    expect(await within(pane).findByRole('status')).toHaveTextContent('2 analyses are queued.');
    expect(asked).toHaveLength(1);
    expect(asked[0]).toContain(`/api/v1/assets/${asset.id}/analyze`);
  });

  it('does not say that an analysis runs when nothing was queued', async () => {
    const { pane } = await open({}, 'triager', { status: 202, body: { queued: 0 } });
    await userEvent.click(within(pane).getByRole('button', { name: 'Analyse now' }));
    expect(await within(pane).findByRole('status')).toHaveTextContent(/^Nothing was queued/);
  });

  it('gives the reason when the server refuses, such as a second request within five minutes', async () => {
    const detail = 'This asset was analysed on request less than 5 minutes ago. Try again in 212 seconds.';
    const { pane } = await open({}, 'triager', { status: 429, body: { title: 'Too soon', status: 429, detail } });
    await userEvent.click(within(pane).getByRole('button', { name: 'Analyse now' }));
    expect(await within(pane).findByText(detail)).toBeInTheDocument();
    expect(within(pane).queryByRole('status')).toBeNull();
  });

  it('offers no analysis to a viewer, but still the files', async () => {
    const { pane } = await open({}, 'viewer');
    await waitFor(() => expect(within(pane).queryByRole('button', { name: 'Analyse now' })).toBeNull());
    expect(within(pane).getByRole('link', { name: 'SBOM as SPDX' })).toBeInTheDocument();
  });

  it('offers neither files nor an analysis when no SBOM was sent', async () => {
    const { pane } = await open({ component_count: 0, application_id: undefined, application_name: undefined, critical_findings: 0, high_findings: 0, total_findings: 0, last_seen_at: undefined });
    for (const text of ['No SBOM yet', 'No application', 'Never', 'None']) expect(within(pane).getByText(text)).toBeInTheDocument();
    expect(within(pane).queryByRole('link')).toBeNull();
    expect(within(pane).queryByRole('button', { name: 'Analyse now' })).toBeNull();
  });
});
