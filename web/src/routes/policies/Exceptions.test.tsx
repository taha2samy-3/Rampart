import { screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import type { ExceptionItem } from '@/api/types';
import { mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const exception = (name: string, over: Partial<ExceptionItem> = {}): ExceptionItem => ({
  namespace: 'acme', name, ref: `acme/${name}`, status: 'approved', acceptance_id: `ra-${name}`, findings: 4, held: 3, approver: 'user:boss@acme.example',
  spec: { condition: 'finding.severity == "low"', justification: 'behind the VPN', owner: 'sara@acme.example', expiresAt: '2027-03-01T12:00:00Z', onExpiry: 'reactivate', maxFindings: 100 },
  ...over,
});
const row = async (name: string) => within((await screen.findByText(name)).closest('li') as HTMLElement);

describe('exceptions (D231)', () => {
  it('says that none is configured, and how to add one', async () => {
    mockFetch({ loggedIn: true, role: 'viewer' });
    renderApp('/policies');
    expect(await screen.findByText('No exception is configured. An Exception resource adds one.')).toBeInTheDocument();
  });

  it('says what each accepts, until when, and who decided', async () => {
    mockFetch({
      loggedIn: true,
      role: 'viewer',
      exceptions: [
        exception('vpn'),
        exception('full', { held: 100, problem: 'it holds as many findings as it may, 100' }),
        exception('waits', { status: 'pending', held: 0, findings: 1, approver: undefined, spec: { ...exception('x').spec, onExpiry: 'notify_only' } }),
        exception('no', { status: 'rejected', held: 0, findings: 0, decision_note: 'too broad' }),
      ],
    });
    const { container } = renderApp('/policies');
    const vpn = await row('vpn');
    for (const text of [/^In force until .*2027/, 'finding.severity == "low"', 'behind the VPN', 'sara@acme.example', /2027.*go back to the queue/, 'Accepts 3 findings of at most 100', 'By boss@acme.example']) {
      expect(vpn.getByText(text)).toBeInTheDocument();
    }
    expect(vpn.getByRole('link', { name: 'Show the findings of vpn' })).toHaveAttribute('href', '/findings?q=acceptance%3Ara-vpn');
    expect(vpn.getByRole('link', { name: 'Show the decision on vpn' })).toHaveAttribute('href', '/workflow?sel=ra-vpn');
    expect(vpn.queryByRole('alert')).not.toBeInTheDocument();
    expect((await row('full')).getByRole('alert')).toHaveTextContent('it holds as many findings as it may, 100');
    const waits = await row('waits');
    expect(waits.getByText('Waiting for approval')).toBeInTheDocument();
    expect(waits.getByText('Would accept 1 finding')).toBeInTheDocument();
    expect(waits.getByText(/stay accepted, and people are told/)).toBeInTheDocument();
    expect(waits.queryByText(/^Accepts|^By /)).not.toBeInTheDocument();
    const no = await row('no');
    expect(no.getByText('Rejected')).toBeInTheDocument();
    expect(no.getByText('By boss@acme.example: too broad')).toBeInTheDocument();
    expect(no.queryByRole('link', { name: /findings of no/ })).not.toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('says why one accepts nothing, and offers no decision that does not exist', async () => {
    mockFetch({
      loggedIn: true,
      role: 'viewer',
      exceptions: [
        exception('many', { status: 'refused', acceptance_id: undefined, approver: undefined, findings: 0, held: 0, problem: '412 findings match the condition' }),
        exception('typo', { status: 'invalid', acceptance_id: undefined, approver: undefined, findings: 0, held: 0, error: 'undefined field severty' }),
        exception('fresh', { status: 'waiting', acceptance_id: undefined, approver: undefined, findings: 0, held: 0 }),
        exception('newer', { status: 'from_a_newer_server' }),
      ],
    });
    renderApp('/policies');
    const many = await row('many');
    expect(many.getByText('Accepts nothing')).toBeInTheDocument();
    expect(many.getByRole('alert')).toHaveTextContent('412 findings match the condition');
    expect(many.queryByRole('link')).not.toBeInTheDocument();
    expect((await row('typo')).getByText('Not in force')).toBeInTheDocument();
    expect((await row('typo')).getByRole('alert')).toHaveTextContent('severty');
    expect((await row('fresh')).getByText('Not looked at yet')).toBeInTheDocument();
    expect((await row('newer')).getByText('from_a_newer_server')).toBeInTheDocument();
  });

  it('says so when they cannot be loaded', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', exceptionsFail: true });
    renderApp('/policies');
    expect(await screen.findByText('The exceptions could not be loaded')).toBeInTheDocument();
  });
});
