import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { appPage, mockFetch, renderApp } from '@/test/helpers';

afterEach(() => vi.unstubAllGlobals());

const page = { loggedIn: true, appPages: { 'app-1': appPage(1) } } as const;
const shop = { ref: 'component:default/shop', kind: 'Component', name: 'shop', owner: 'group:default/payments', type: 'service', lifecycle: 'production', system: 'system:default/checkout' };
const worker = { ref: 'component:default/shop-worker', kind: 'Component', name: 'shop-worker', owner: 'user:default/jane' };

describe('who answers for an application', () => {
  it('shows the team and where it comes from, who is on call, the labels, the rules and the entity', async () => {
    mockFetch({
      ...page,
      codeowners: {
        content: '* @acme/payments\n', updated_by: 'ci:github/acme/shop', updated_at: '2026-11-10T10:00:00Z', invalid_lines: [3, 9],
        rules: [{ line: 1, pattern: '*', owners: ['@acme/payments', 'sara@acme.example'] }, { line: 4, pattern: '/docs/', owners: [] }],
      },
      catalogInfo: { content: 'kind: Component\n', entity: shop, entities: [shop, worker], team: 'payments', team_source: 'resource', on_call: 'payments-oncall', labels: { tier: '1' } },
    });
    const { container } = renderApp('/applications/app-1?tab=ownership');
    const team = await screen.findByRole('region', { name: 'Team' });
    expect(await within(team).findByText('payments')).toBeInTheDocument();
    expect(within(team).getByText('(from the Application resource)')).toBeInTheDocument();
    expect(within(team).getByText('payments-oncall')).toBeInTheDocument();
    expect(within(team).getByText('tier=1')).toBeInTheDocument();
    const link = within(team).getByRole('link', { name: 'Open findings nobody owns' });
    expect(decodeURIComponent(link.getAttribute('href')!).replaceAll('+', ' ')).toContain('app:app-1 owner:none state:open,under_investigation,affected');

    const rows = within(await screen.findByRole('table', { name: 'Rules of the CODEOWNERS file' })).getAllByRole('row');
    expect(rows).toHaveLength(3);
    expect(rows[1]).toHaveTextContent('1*@acme/payments, sara@acme.example');
    expect(rows[2]).toHaveTextContent('4/docs/Nobody');
    const owners = screen.getByRole('region', { name: 'Code owners' });
    expect(within(owners).getByText('2 lines are skipped: 3, 9.')).toBeInTheDocument();
    expect(within(owners).getByText(/^Sent by ci:github\/acme\/shop on /)).toBeInTheDocument();
    await userEvent.click(within(owners).getByText('Show the file'));
    expect(within(owners).getByLabelText('The file as it was sent')).toHaveTextContent('* @acme/payments');

    const entity = screen.getByRole('region', { name: 'Backstage' });
    expect(within(entity).getByText('component:default/shop')).toBeInTheDocument();
    expect(within(entity).getByText('group:default/payments')).toBeInTheDocument();
    expect(within(entity).getByText('component:default/shop-worker')).toBeInTheDocument(); // the other one of the file
    expect(await axe(container)).toHaveNoViolations();
  });

  it('a team that is the owner in Backstage says so', async () => {
    mockFetch({ ...page, catalogInfo: { content: 'x', entity: shop, entities: [shop], team: 'group:default/payments', team_source: 'backstage' } });
    renderApp('/applications/app-1?tab=ownership');
    const team = await screen.findByRole('region', { name: 'Team' });
    expect(await within(team).findByText('(the owner of its Backstage entity)')).toBeInTheDocument();
    expect(within(team).getByText('Not set')).toBeInTheDocument(); // nobody is on call
  });

  it('an application with nothing sent says what is missing and where CI sends it', async () => {
    mockFetch(page);
    renderApp('/applications/app-1?tab=ownership');
    expect(await screen.findByText('No CODEOWNERS file yet.')).toBeInTheDocument();
    expect(screen.getByText('PUT /api/v1/applications/app-1/codeowners')).toBeInTheDocument();
    expect(await screen.findByText('No catalog-info.yaml yet.')).toBeInTheDocument();
    expect(screen.getByText('PUT /api/v1/applications/app-1/catalog-info')).toBeInTheDocument();
    expect(screen.getAllByText('Not set')).toHaveLength(2);
    expect(screen.queryByText('Show the file')).toBeNull();
    expect(screen.queryByText('Labels')).toBeNull();
  });

  it('one skipped line is said in the singular, and a file with no usable rule says so', async () => {
    mockFetch({ ...page, codeowners: { content: '!/vendor/\n', invalid_lines: [1] } });
    renderApp('/applications/app-1?tab=ownership');
    expect(await screen.findByText('Line 1 is skipped.')).toBeInTheDocument();
    expect(screen.getByText('The file has no rule that can be used.')).toBeInTheDocument();
    expect(screen.queryByRole('table', { name: 'Rules of the CODEOWNERS file' })).toBeNull();
  });

  it('one part that fails leaves the other readable, and can be tried again', async () => {
    const calls = mockFetch({ ...page, codeowners: 'error', catalogInfo: { entities: [], team: 'payments', team_source: 'resource' } });
    renderApp('/applications/app-1?tab=ownership');
    expect(await screen.findByText('The CODEOWNERS file could not be loaded')).toBeInTheDocument();
    expect(await screen.findByText('payments')).toBeInTheDocument();
    const asked = () => calls.filter((c) => c.url.endsWith('/codeowners')).length;
    const before = asked();
    await userEvent.click(screen.getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(asked()).toBe(before + 1));
  });
});
