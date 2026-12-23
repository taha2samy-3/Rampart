import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import type { AutomationMatch, AutomationPolicyItem } from '@/api/types';
import { mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const NONE = { simulated: 0, applied: 0, nothing_to_change: 0, refused: 0, error: 0 };
const policy = (name: string, over: Partial<AutomationPolicyItem> = {}): AutomationPolicyItem => ({
  origin: 'tenant', namespace: 'acme', name, ref: `acme/${name}`, in_force: true, results: NONE,
  spec: { mode: 'simulate', condition: 'finding.kev', actions: { addTags: ['kev'] } },
  ...over,
});
const match = (i: number, over: Partial<AutomationMatch> = {}): AutomationMatch => ({
  finding_id: `f-${i}`, title: `Finding ${i}`, severity: 'high', state: 'open', application: 'shop', mode: 'simulate', outcome: 'simulated', matched_at: '2026-12-23T10:00:00Z', ...over,
});
const row = async (name: string) => (await screen.findByText(name)).closest('li') as HTMLElement;

describe('automation policies (D228)', () => {
  it('says that none is configured, and how one starts', async () => {
    mockFetch({ loggedIn: true, role: 'viewer' });
    renderApp('/policies');
    expect(await screen.findByText(/No automation policy is configured/)).toHaveTextContent('it starts as a simulation');
  });

  it('says in words what each policy does, whether it runs, and what it did', async () => {
    mockFetch({
      loggedIn: true,
      role: 'viewer',
      automationPolicies: [
        policy('tests', {
          origin: 'cluster', namespace: undefined, ref: 'cluster:tests', results: { ...NONE, applied: 12, refused: 1, last_match_at: '2026-12-23T10:00:00Z' },
          spec: {
            mode: 'enforce', description: 'Test code is not shipped.', condition: 'finding.file.startsWith("test/")',
            actions: { setState: { state: 'out_of_scope', note: 'test code' }, setSeverity: { severity: 'low', reason: 'noise' }, addTags: ['a', 'b'], setOwner: 'qa@acme.example' },
          },
        }),
        policy('trial', { results: { ...NONE, simulated: 1 } }),
        policy('off', { spec: { enabled: false, mode: 'enforce', condition: 'true', actions: { addTags: ['x'] } } }),
        policy('broken', { in_force: false, error: 'undefined field severty' }),
      ],
    });
    const { container } = renderApp('/policies');
    const tests = within(await row('tests'));
    for (const text of ['Cluster', 'Enforced', 'Test code is not shipped.', 'finding.file.startsWith("test/")', 'Set the state to Out of scope: test code',
      'Set the severity to low: noise', 'Add the tags a, b', 'Make qa@acme.example the owner', 'Acted on 12 findings', '1 refused']) {
      expect(tests.getByText(text)).toBeInTheDocument();
    }
    const trial = within(await row('trial'));
    expect(trial.getByText('Simulation: changes nothing')).toBeInTheDocument();
    expect(trial.getByText('Would act on 1 finding')).toBeInTheDocument();
    expect(trial.queryByText(/^Acted/)).not.toBeInTheDocument();
    const off = within(await row('off'));
    expect(off.getByText('Switched off')).toBeInTheDocument();
    expect(off.getByText('It has matched no finding yet.')).toBeInTheDocument();
    expect(off.queryByRole('button')).not.toBeInTheDocument();
    const broken = within(await row('broken'));
    expect(broken.getByText('Not in force')).toBeInTheDocument();
    expect(broken.getByRole('alert')).toHaveTextContent('undefined field severty');
    expect(await axe(container)).toHaveNoViolations();
  });

  it('says when a policy runs, whom it tells and when it fails the gate (D230)', async () => {
    mockFetch({
      loggedIn: true,
      role: 'viewer',
      automationPolicies: [
        policy('late', { spec: { mode: 'enforce', condition: 'true', triggers: ['finding.sla_breached', 'finding.reopened'], actions: { notify: { connectors: ['slack-appsec', 'mail'], message: 'Overdue' } } } }),
        policy('gate', { spec: { mode: 'enforce', condition: 'true', triggers: ['finding.created'], actions: { notify: {}, failGate: { reason: 'No new secrets' } } } }),
        policy('newer', { spec: { condition: 'true', triggers: ['finding.from_a_newer_server'], actions: { addTags: ['x'] } } }),
      ],
    });
    renderApp('/policies');
    const late = within(await row('late'));
    expect(late.getByText('when its deadline passes, when a fixed one is reported again')).toBeInTheDocument();
    expect(late.getByText('Tell people in Rampart and with slack-appsec, mail: Overdue')).toBeInTheDocument();
    const gate = within(await row('gate'));
    expect(gate.getByText('when a scan reports a new finding')).toBeInTheDocument();
    expect(gate.getByText('Tell people in Rampart, and with the connectors whose routing accepts it')).toBeInTheDocument();
    expect(gate.getByText('Fail the CI gate of a build where it is new: No new secrets')).toBeInTheDocument();
    expect(within(await row('newer')).getByText('finding.from_a_newer_server')).toBeInTheDocument();
    expect(within(await row('newer')).queryByText(/Tell people|Fail the CI gate/)).not.toBeInTheDocument();
  });

  it('lists the findings of one policy, page by page, with the reason of a refusal', async () => {
    mockFetch({
      loggedIn: true,
      role: 'viewer',
      automationPolicies: [policy('p', { results: { ...NONE, simulated: 2, refused: 1 } }), policy('other', { results: { ...NONE, simulated: 1 } })],
      automationMatches: { 'acme/p': [[match(1), match(2, { outcome: 'refused', detail: 'the finding is already decided: not_affected' })], [match(3)]], 'acme/other': [[match(9)]] },
    });
    const { container } = renderApp('/policies');
    const show = await screen.findByRole('button', { name: 'Show the findings of p' });
    expect(show).toHaveAttribute('aria-expanded', 'false');
    await userEvent.click(show);
    const table = await screen.findByRole('table', { name: 'Findings that p matched' });
    expect(within(table).getByRole('link', { name: 'Finding 1' })).toHaveAttribute('href', '/findings/f-1');
    expect(within(table).getByText('the finding is already decided: not_affected')).toBeInTheDocument();
    expect(within(table).queryByText('Finding 9')).not.toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
    await userEvent.click(screen.getByRole('button', { name: 'Load more' }));
    expect(await within(table).findByText('Finding 3')).toBeInTheDocument();
    expect(within(table).getByText('Finding 1')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Load more' })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Hide the findings of p' }));
    expect(screen.queryByRole('table', { name: 'Findings that p matched' })).not.toBeInTheDocument();
  });

  it('says so when the findings cannot be loaded', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', automationPolicies: [policy('p', { results: { ...NONE, simulated: 1 } })], automationMatchesFail: true });
    renderApp('/policies');
    await userEvent.click(await screen.findByRole('button', { name: 'Show the findings of p' }));
    expect(await screen.findByText('The findings of the policy could not be loaded', {}, { timeout: 8000 })).toBeInTheDocument();
  }, 12000);
});
