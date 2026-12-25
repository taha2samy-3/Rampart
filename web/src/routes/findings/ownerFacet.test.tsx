import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { finding, mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const asked = (calls: { url: string }[]) =>
  calls.filter((c) => c.url.startsWith('/api/v1/findings?')).map((c) => new URL(c.url, 'http://x').searchParams.get('q') ?? '');

describe('the owner in the filters of the findings', () => {
  it('asks the server for mine, for nobody\'s, and for both', async () => {
    const calls = mockFetch({ loggedIn: true, findings: [finding(1)] });
    const { history } = renderApp('/findings?q=state:open');
    const owner = within(await screen.findByRole('group', { name: 'Owner' }));

    await userEvent.click(owner.getByRole('checkbox', { name: 'Me' }));
    await waitFor(() => expect(asked(calls)).toContain('state:open owner:me'));
    await userEvent.click(owner.getByRole('checkbox', { name: 'Nobody' }));
    await waitFor(() => expect(asked(calls)).toContain('state:open owner:me,none'));
    await userEvent.click(owner.getByRole('checkbox', { name: 'Me' }));
    await userEvent.click(owner.getByRole('checkbox', { name: 'Nobody' }));
    await waitFor(() => expect(decodeURIComponent(history.location.search)).toBe('?q=state:open'));
  });

  it('is ticked by a link that carries the filter', async () => {
    mockFetch({ loggedIn: true, findings: [finding(1)] });
    renderApp('/findings?q=owner:me');
    const owner = within(await screen.findByRole('group', { name: 'Owner' }));
    expect(owner.getByRole('checkbox', { name: 'Me' })).toBeChecked();
    expect(owner.getByRole('checkbox', { name: 'Nobody' })).not.toBeChecked();
  });
});
