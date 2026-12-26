import type { ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { axe } from 'vitest-axe';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import '@/lib/i18n';
import type { GateVerdict } from '@/api/types';
import { GateVerdicts } from './GateVerdicts';

vi.mock('@tanstack/react-router', async (orig) => ({
  ...(await orig<object>()),
  Link: ({ to, params, search, children }: { to: string; params?: { id: string }; search?: Record<string, string>; children: ReactNode }) => (
    <a href={to.replace('$id', params?.id ?? '') + (search ? `?${new URLSearchParams(search)}` : '')}>{children}</a>
  ),
}));

const at = (min: number) => new Date(Date.now() - min * 60_000).toISOString();
const verdict = (id: string, over: Partial<GateVerdict> = {}): GateVerdict => ({
  id, scan_source_id: 's', commit: 'abcdef0123456789', repository: 'github.com/acme/shop', branch: 'main', applications: [{ id: 'a1', name: 'Shop' }], runs: ['0123456789ab'],
  expected: ['semgrep', 'trivy'], fail_on: 'high', outcome: 'passed', reasons: ['no new or reactivated finding at high or above'], new: 0, fixed: 0, existing: 4,
  blocking_count: 0, blocking: [], asked: 1, created_at: at(5), asked_at: at(5), ...over,
});

let asked: string[];
let answer: (url: URL) => Response;
const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { 'Content-Type': status < 400 ? 'application/json' : 'application/problem+json' } });
const show = (application?: string) => render(<QueryClientProvider client={new QueryClient()}><GateVerdicts application={application} /></QueryClientProvider>);
const row = (name: RegExp) => screen.getByRole('row', { name });

beforeEach(() => {
  asked = [];
  vi.stubGlobal('fetch', vi.fn(async (u: string | URL | Request) => {
    const url = new URL(u instanceof Request ? u.url : String(u), 'http://x');
    asked.push(url.pathname + url.search);
    return answer(url);
  }));
});
afterEach(() => vi.unstubAllGlobals());

describe('what the CI gate answered (D266)', () => {
  it('says each result and its reason in words', async () => {
    answer = () => json({ items: [
      verdict('1', { branch: 'refs/pull/7/merge', outcome: 'blocked', blocking_count: 2 }),
      verdict('2', { branch: 'gl', outcome: 'blocked', blocking_count: 1 }),
      verdict('3', { branch: 'ok' }),
      verdict('4', { branch: 'below', new: 1 }),
      verdict('5', { branch: 'refs/heads/broken', outcome: 'run_failed' }),
      verdict('6', { branch: 'unread', outcome: 'not_read' }),
      verdict('7', { branch: '', repository: '', commit: '', image_digest: 'sha256:0011223344556677', applications: [], outcome: 'timed_out' }),
    ] });
    const { container } = show();
    await screen.findByRole('table', { name: 'Builds' });
    const words = (r: HTMLElement) => within(r).getAllByRole('cell').slice(1, 4).map((c) => c.textContent);
    expect(words(row(/Pull request 7 abcdef0/))).toEqual(['Refused', '2 new findings have to be fixed first', 'Shop']);
    expect(words(row(/^gl/))[1]).toBe('1 new finding has to be fixed first');
    expect(words(row(/^ok/))).toEqual(['Passed', 'Nothing new', 'Shop']);
    expect(words(row(/^below/))[1]).toBe('1 new finding, below high');
    expect(words(row(/^broken/))[0]).toBe('Report failed');
    expect(words(row(/^unread/))[0]).toBe('Could not be read');
    expect(words(row(/^Image 001122334455/))).toEqual(['Out of time', 'A report of this build did not come in time', 'Not known']);
    expect(within(row(/^ok/)).getByRole('link', { name: 'Shop' })).toHaveAttribute('href', '/applications/a1?tab=builds');
    expect(await axe(container)).toHaveNoViolations();
  });

  it('opens a refused build: what to fix, the policy, the runs, and only an address that is one', async () => {
    answer = () => json({ items: [
      verdict('1', {
        outcome: 'blocked', new: 60, blocking_count: 52, asked: 3, reasons: ['60 new or reactivated finding(s) at high or above'], pipeline_url: 'javascript:alert(1)',
        blocking: [
          { key: 'k1', title: 'SQL injection', severity: 'critical', path: 'a.go', run: 'r', finding_id: 'f1' },
          { key: 'k2', title: 'A key in a file', severity: 'low', run: 'r', policy: 'sec/no-secrets', reason: 'never merge one' },
          { key: 'k3-without-a-title', severity: 'high', run: 'r' },
        ],
      }),
      verdict('2', { branch: 'late', outcome: 'timed_out', fail_on: 'critical', reasons: ['waiting for trivy: no run uploaded yet', 'timeout'], pipeline_url: 'https://ci.example/7' }),
    ] });
    const { container } = show();
    const user = userEvent.setup();
    const first = await screen.findByRole('button', { name: /^main/ });
    expect(first).toHaveAttribute('aria-expanded', 'false');
    await user.click(first);
    expect(first).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByRole('link', { name: 'SQL injection' })).toHaveAttribute('href', '/findings/f1');
    expect(screen.getByRole('img', { name: 'Critical' })).toBeInTheDocument();
    expect(screen.getByText('A key in a file').tagName).toBe('SPAN'); // of a pull request: it has no page
    expect(screen.getByText(/Refused by the policy/)).toHaveTextContent('Refused by the policy sec/no-secrets: never merge one');
    expect(screen.getByText('Finding k3-without-a')).toBeInTheDocument();
    expect(screen.getByText('The 3 worst of 52 are listed.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: '01234567' })).toHaveAttribute('href', '/ingestion?sel=0123456789ab');
    expect(screen.getByText(/^3 times, from/)).toBeInTheDocument();
    expect(screen.getByText('Semgrep, Trivy')).toBeInTheDocument();
    expect(container.innerHTML).not.toContain('javascript:');
    expect(await axe(container)).toHaveNoViolations();

    await user.click(screen.getByRole('button', { name: /^late/ })); // one at a time
    expect(first).toHaveAttribute('aria-expanded', 'false');
    expect(screen.getByText('waiting for trivy: no run uploaded yet')).toBeInTheDocument();
    expect(screen.queryByText('timeout')).toBeNull();
    expect(screen.getByText(/^New critical findings/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'https://ci.example/7' })).toHaveAttribute('rel', 'noopener noreferrer');
  });

  it('asks for one application, one result, and the next page', async () => {
    answer = (u) => {
      if (u.searchParams.get('outcome') === 'timed_out') return json({ items: null });
      return u.searchParams.get('cursor') ? json({ items: [verdict('2', { branch: 'older' })] }) : json({ items: [verdict('1')], next_cursor: 'c2' });
    };
    show('a1');
    const user = userEvent.setup();
    await screen.findByRole('table');
    expect(screen.queryByRole('columnheader', { name: 'Application' })).toBeNull(); // it is the page's
    await user.click(screen.getByRole('button', { name: 'Load more builds' }));
    expect(await screen.findByRole('button', { name: /^older/ })).toBeInTheDocument();
    expect(screen.getByText('That is every build.')).toBeInTheDocument();
    await user.selectOptions(screen.getByRole('combobox', { name: 'Show' }), 'Out of time');
    expect(await screen.findByText('No build has the result "Out of time".')).toBeInTheDocument();
    expect(asked).toEqual([
      '/api/v1/gate-verdicts?application=a1', '/api/v1/gate-verdicts?application=a1&cursor=c2', '/api/v1/gate-verdicts?application=a1&outcome=timed_out',
    ]);
  });

  it('tells how to begin when nobody asked, and what is wrong when it cannot be read', async () => {
    answer = () => json({ items: [] });
    const { unmount } = show();
    expect(await screen.findByText('No pipeline has asked yet')).toBeInTheDocument();
    expect(screen.getByText(/rampart gate --expect/)).toBeInTheDocument();
    unmount();
    answer = () => json({ type: 'x', title: 'No', status: 403 }, 403);
    show();
    expect(await screen.findByText('The answers of the CI gate could not be loaded')).toBeInTheDocument();
  });
});
