import { screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { finding, mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const heading = /conditions of the risk policy failed on this finding/;

async function open(errors: string[] | null) {
  const row = finding(1, 'critical');
  (row.risk as Record<string, unknown>).errors = errors;
  mockFetch({ loggedIn: true, findings: [row] });
  renderApp('/findings?sel=f-1');
  return screen.findByRole('complementary', { name: 'Finding details' });
}

// The server sent the factors it could not work out, and nothing showed them (D62, D249).
describe('a score that could not be worked out whole', () => {
  it('names each condition that failed', async () => {
    const pane = await open(['Exposed: no such key: zone', 'Old: division by zero']);
    expect(await within(pane).findByText(heading)).toBeInTheDocument();
    expect(within(pane).getByText('Exposed: no such key: zone')).toBeInTheDocument();
    expect(within(pane).getByText('Old: division by zero')).toBeInTheDocument();
  });

  it('says nothing when all is well', async () => {
    const pane = await open(null);
    await within(pane).findByText('Why this score');
    expect(within(pane).queryByText(heading)).toBeNull();
  });
});
