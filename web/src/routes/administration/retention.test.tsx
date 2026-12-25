import { screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import type { TenantRetention } from '@/api/types';
import { mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const retention = (over: Partial<TenantRetention> = {}): TenantRetention => ({
  enabled: true, resources: ['cluster/default', 'acme/ours'], problems: [],
  periods: [
    { name: 'resolvedFindingsDays', value: 0, set_by: 'tenant' }, { name: 'rawReportsDays', value: 1, set_by: 'configuration' },
    { name: 'sboms.keepPerTrack', value: 50, set_by: 'configuration' }, { name: 'auditDays', value: 2555, set_by: 'cluster' },
  ],
  ...over,
});
const section = () => screen.findByRole('region', { name: 'How long data is kept' });

describe('administration: how long data is kept', () => {
  it('says each period and whose word it is, to someone who is not an administrator too', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', retention: retention() });
    renderApp('/administration');
    const region = await section();
    const row = async (name: string) => (await within(region).findByText(name)).closest('tr')!.textContent;
    expect(await row('Fixed findings, with their timeline')).toBe('Fixed findings, with their timelineFor everRetentionPolicy of this tenant');
    expect(await row('Reports as the scanner wrote them')).toContain('1 dayPlatform configuration');
    expect(await row('SBOMs of one asset and branch')).toContain('The newest 50');
    expect(await row('Audit log')).toContain('2555 daysClusterRetentionPolicy');
    expect(within(region).getByText('In force: cluster/default, acme/ours')).toBeInTheDocument();
    expect(within(region).queryByText(/turned off|refused|Nothing is deleted/)).toBeNull();
    expect(await axe(region)).toHaveNoViolations();
  });

  it('says when nothing is deleted at all', async () => {
    mockFetch({ loggedIn: true, retention: retention({ enabled: false }) });
    renderApp('/administration');
    expect(await within(await section()).findByText(/^Deletion is turned off/)).toBeInTheDocument();
  });

  it('says that a change is refused, and what stopped the deletion', async () => {
    mockFetch({ loggedIn: true, retention: retention({ stopped: 'acme/ours: unknown field', periods: [], resources: [], problems: [{ resource: 'acme/ours', error: 'the minimum is 180' }] }) });
    renderApp('/administration');
    const region = await section();
    expect(await within(region).findByText(/acme\/ours: unknown field/)).toBeInTheDocument();
    expect(within(region).getByText(/the minimum is 180/)).toBeInTheDocument();
    expect(within(region).queryByRole('table')).toBeNull();
  });

  it('shows the problem, not a period, when they cannot be read', async () => {
    mockFetch({ loggedIn: true, retention: 'error' });
    renderApp('/administration');
    const region = await section();
    expect(await within(region).findByText('The retention periods could not be read')).toBeInTheDocument();
    expect(within(region).queryByRole('table')).toBeNull();
  });
});
