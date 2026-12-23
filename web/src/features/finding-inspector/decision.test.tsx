import { screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import type { Decision } from '@/api/types';
import { finding, mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

async function inspector(decision?: Decision) {
  const f = finding(1);
  mockFetch({ loggedIn: true, role: 'viewer', findings: [{ ...f, risk: { ...f.risk, decision } } as typeof f] });
  renderApp('/findings?sel=f-1');
  const insp = await screen.findByRole('complementary', { name: 'Finding details' });
  await within(insp).findByRole('heading', { name: 'Reported by' });
  return insp;
}

describe('the decision on a finding (D239)', () => {
  it('says what to do, why, and how long there is', async () => {
    const insp = await inspector({ name: '3-days', title: '3 days', reason: 'Exposed and exploited.', days: 3 });
    expect(within(insp).getByText('3 days')).toBeInTheDocument();
    expect(within(insp).getByText('Exposed and exploited. 3 days from when it was first seen.')).toBeInTheDocument();
    expect(await axe(insp)).toHaveNoViolations();
  });

  it('says that there is no deadline, or that the band gives it, and uses the name when there is no title', async () => {
    expect(within(await inspector({ name: 'next-upgrade', no_deadline: true })).getByText('It has no deadline.')).toBeInTheDocument();
  });

  it('leaves the time to the band when the row has no days', async () => {
    const insp = await inspector({ name: 'attend', reason: 'Sooner than usual' });
    expect(within(insp).getByText('attend')).toBeInTheDocument();
    expect(within(insp).getByText('Sooner than usual. Its deadline is the one of its band.')).toBeInTheDocument();
  });

  it('shows nothing when no row holds', async () => {
    expect(within(await inspector()).queryByText('Decision:')).not.toBeInTheDocument();
  });
});

const sla = { matrix: { critical: { critical: 3 } }, kevDueDate: true, maxDays: 365, startFrom: 'firstSeen', restartOnReactivation: true, pauseDuringRiskAcceptance: true };
const scoring = (decisions?: unknown) => ({ product: 'Rampart', version: 'test', customised: true, risk: { base: {}, bands: {}, factors: [] }, sla: { ...sla, decisions }, environments: [], application_types: [] });

describe('the decision table on the policies page (D239)', () => {
  it('lists the rows in their order, with the time and the findings of each', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', scoring: scoring({ when: 'vuln.id != ""', table: [
      { name: 'act', title: 'Act', when: 'vuln.kev', days: 1, reason: 'As soon as possible.' },
      { name: 'attend', when: 'app.internet_facing' },
      { name: 'later', title: 'Later', when: 'true', noDeadline: true },
    ] }) });
    renderApp('/policies');
    const table = await screen.findByRole('table', { name: 'Decisions' });
    const [, act, attend, later] = within(table).getAllByRole('row');
    expect(act).toHaveTextContent(/Act.*1 day.*As soon as possible\.vuln\.kev/);
    expect(within(act!).getByRole('link', { name: 'See the findings' })).toHaveAttribute('href', expect.stringContaining('decision%3Aact'));
    expect(attend).toHaveTextContent(/attend.*As its band says/);
    expect(later).toHaveTextContent(/Later.*No deadline.*Everything else/);
    expect(screen.getByText('vuln.id != ""')).toBeInTheDocument();
    expect(screen.getByText(/^Every other finding follows its band\. The deadline depends on the band/)).toBeInTheDocument();
    expect(await axe(table)).toHaveNoViolations();
  });

  it('shows only the matrix when the policy has no table', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', scoring: scoring() });
    renderApp('/policies');
    expect(await screen.findByRole('table', { name: 'How long you have' })).toBeInTheDocument();
    expect(screen.queryByRole('table', { name: 'Decisions' })).not.toBeInTheDocument();
    expect(screen.getByText(/^The deadline depends on the band/)).toBeInTheDocument();
    expect(screen.queryByText(/Every other finding/)).not.toBeInTheDocument();
  });
});
