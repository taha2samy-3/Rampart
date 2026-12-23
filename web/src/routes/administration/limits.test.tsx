import { screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { formatBytes } from '@/lib/format';
import { mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const limits = (used: number) => ({
  uploads_per_hour: { limit: 500, used, set_by: 'tenant' as const, resets_at: '2026-12-23T11:00:00Z' },
  report_bytes: { limit: 536870912, set_by: 'platform' as const },
  requests_per_second: 50,
});

describe('administration: the upload limits', () => {
  it('says how much of the hour is used and whose limit each is, to someone who is not an administrator too', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', limits: limits(132) });
    renderApp('/administration');
    const region = await screen.findByRole('region', { name: 'Upload limits' });
    expect(await within(region).findByText('132 of 500')).toBeInTheDocument();
    const meter = within(region).getByRole('meter', { name: 'Reports this hour' });
    expect(meter).toHaveAttribute('aria-valuenow', '132');
    expect(meter).toHaveAttribute('aria-valuemax', '500');
    expect(within(region).getByText('Set for this tenant')).toBeInTheDocument();
    expect(within(region).getByText('512 MB')).toBeInTheDocument();
    expect(within(region).getAllByText('Set for the whole platform')).toHaveLength(2);
    expect(within(region).queryByText(/The limit is reached/)).toBeNull();
    expect(await axe(region)).toHaveNoViolations();
  });

  it('says when more is accepted once the hour is used up', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', limits: limits(500) });
    renderApp('/administration');
    expect(await screen.findByText(/^The limit is reached\. More reports are accepted from /)).toBeInTheDocument();
  });

  it('shows the problem, not a limit, when they cannot be read', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', limits: 'error' });
    renderApp('/administration');
    const region = await screen.findByRole('region', { name: 'Upload limits' });
    expect(await within(region).findByText('The limits could not be read')).toBeInTheDocument();
    expect(within(region).queryByRole('meter')).toBeNull();
  });

  it.each([[900, '900 B'], [12_288, '12 KB'], [4_718_592, '4.5 MB'], [536_870_912, '512 MB'], [1 << 30, '1 GB']])('%i bytes read as %s', (n, text) => {
    expect(formatBytes(n)).toBe(text);
  });
});
