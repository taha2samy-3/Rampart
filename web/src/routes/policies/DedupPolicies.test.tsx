import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import type { DedupPolicyItem, Finding } from '@/api/types';
import { finding, mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const policy = (over: Partial<DedupPolicyItem> = {}): DedupPolicyItem => ({
  origin: 'tenant', namespace: 'shop', name: 'one-issue', ref: 'shop/one-issue', decides: true, cross_tool: { enabled: true }, ...over,
});

async function section(dedup: Parameters<typeof mockFetch>[0]['dedup']) {
  mockFetch({ loggedIn: true, dedup });
  renderApp('/policies');
  return (await screen.findByRole('heading', { name: 'One issue from several tools' })).closest('section')!;
}

describe('dedup policies (D237)', () => {
  it('says what is in use, what it compares, and how many findings it set aside', async () => {
    const s = await section({ items: [policy({ cross_tool: { enabled: true, categories: ['sca', 'sast'] } })], set_aside: 1 });
    expect(await within(s).findByText('one-issue')).toBeInTheDocument();
    expect(within(s).getByText('In use')).toBeInTheDocument();
    expect(within(s).getByText(/same vulnerability in the same package/)).toBeInTheDocument();
    expect(within(s).getByText(/same weakness in the same function/)).toBeInTheDocument();
    expect(within(s).getByText(/1 finding is set aside now/)).toBeInTheDocument();
    expect(within(s).getByRole('link', { name: 'Show the duplicates' })).toHaveAttribute('href', expect.stringContaining('state%3Aduplicate'));
    expect(await axe(s)).toHaveNoViolations();
  });

  it('compares packages only when the policy names nothing', async () => {
    const s = await section({ items: [policy()] });
    expect(await within(s).findByText(/same vulnerability in the same package/)).toBeInTheDocument();
    expect(within(s).queryByText(/same weakness/)).not.toBeInTheDocument();
    expect(within(s).queryByText(/set aside now/)).not.toBeInTheDocument();
  });

  it('tells a policy that is not used, one that is off, and one with an error', async () => {
    const s = await section({ items: [
      policy({ cross_tool: { enabled: false } }),
      policy({ name: 'broken', ref: 'shop/broken', decides: false, error: 'unknown field "scope"' }),
      policy({ origin: 'cluster', namespace: undefined, name: 'all', ref: 'cluster:all', decides: false }),
    ] });
    expect(await within(s).findByText('Switched off')).toBeInTheDocument();
    expect(within(s).getByText(/another policy comes before it/)).toBeInTheDocument();
    expect(within(s).getByText('Not in force')).toBeInTheDocument();
    expect(within(s).getByText('Cluster')).toBeInTheDocument();
    expect(within(s).getByRole('alert')).toHaveTextContent('unknown field "scope"');
  });

  it('says that nothing is configured, and offers another try when it cannot be loaded', async () => {
    const s = await section({});
    expect(await within(s).findByText(/No dedup policy is configured/)).toBeInTheDocument();
  });

  it('offers another try when it cannot be loaded', async () => {
    const s = await section('error');
    const alert = await within(s).findByText('The policies could not be loaded');
    expect(alert).toBeInTheDocument();
    await userEvent.click(within(s).getByRole('button', { name: /again|retry/i }));
  });
});

describe('a duplicate says why it is one', () => {
  const open = async (over: Partial<Finding>) => {
    const row = finding(1);
    mockFetch({ loggedIn: true, findings: [{ ...row, finding: { ...row.finding, ...over } as typeof row.finding }] });
    renderApp('/findings?sel=f-1');
    return screen.findByRole('complementary', { name: 'Finding details' });
  };

  it('set aside by the policy: what stands for it, and how to take it out', async () => {
    const insp = await open({ state: 'duplicate', cross_tool: 'aside', duplicate_of_id: 'f-9', state_reason: 'another tool reports the same issue' });
    expect(await within(insp).findByText(/the dedup policy set this one aside/)).toBeInTheDocument();
    expect(within(insp).getByText(/change its state to Open/)).toBeInTheDocument();
    expect(within(insp).getByRole('link', { name: 'Open the other finding' })).toHaveAttribute('href', '/findings/f-9');
    expect(within(insp).queryByText('another tool reports the same issue')).not.toBeInTheDocument();
  });

  it('marked by a person: only that, and the other finding', async () => {
    const insp = await open({ state: 'duplicate', duplicate_of_id: 'f-9' });
    expect(await within(insp).findByText(/Somebody marked this as a duplicate/)).toBeInTheDocument();
    expect(within(insp).queryByText(/dedup policy/)).not.toBeInTheDocument();
  });

  it('taken out by a person: the policy leaves it alone', async () => {
    const insp = await open({ state: 'open', cross_tool: 'apart' });
    expect(await within(insp).findByText(/this is an issue of its own/)).toBeInTheDocument();
  });

  it('says nothing about it on any other finding', async () => {
    const insp = await open({ state: 'open' });
    await within(insp).findByRole('heading', { name: 'Reported by' });
    expect(within(insp).queryByText(/dedup policy|marked this as a duplicate/)).not.toBeInTheDocument();
  });
});
