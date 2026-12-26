import type { ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { axe } from 'vitest-axe';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { en } from '@/lib/i18n/en';
import '@/lib/i18n';
import { JobsMenu } from '@/features/jobs/JobsMenu';
import type { Job, JobsResponse, ScheduledTask } from '@/features/jobs/jobs';
import { JobsRoute } from './JobsRoute';

const navigate = vi.fn();
vi.mock('@tanstack/react-router', async (orig) => ({
  ...(await orig<object>()),
  useNavigate: () => navigate,
  Link: ({ to, params, search, children }: { to: string; params?: { id: string }; search?: { sel: string }; children: ReactNode }) => (
    <a href={to.replace('$id', params?.id ?? '') + (search ? `?sel=${search.sel}` : '')}>{children}</a>
  ),
}));

let held: string[] = [];
vi.mock('@/app/useAccess', () => ({ useAccess: () => ({ can: (_: undefined, p: string) => held.includes(p) }) }));

const at = (min: number) => new Date(Date.now() + min * 60_000).toISOString();
const job = (id: number, over: Partial<Job> = {}): Job => ({ id, kind: 'report', name: 'trivy', state: 'done', can_retry: false, attempt: 1, max_attempts: 8, at: at(-3), ...over });
const task = (id: string, over: Partial<ScheduledTask> = {}): ScheduledTask => ({
  id, every_seconds: 900, can_run: false, state: 'idle', last_at: at(-5), last_ok: true, duration_ms: 11_000, next_at: at(9.5), runs: [{ at: at(-5), ok: true }], ...over,
});
const board = (over: Partial<JobsResponse> = {}): JobsResponse => ({
  lanes: [{ kind: 'report', running: 0, waiting: 0, retrying: 0 }, { kind: 'analysis', running: 0, waiting: 0, retrying: 0 }, { kind: 'notification', running: 0, waiting: 0, retrying: 0 }],
  running: [], recent: [], schedule: [], ...over,
});

let answer: () => Response;
const show = (ui: ReactNode) => render(<QueryClientProvider client={new QueryClient()}>{ui}</QueryClientProvider>);
const serve = (b: JobsResponse) => { answer = () => new Response(JSON.stringify(b), { headers: { 'Content-Type': 'application/json' } }); };
const cells = (row: HTMLElement) => within(row).getAllByRole('cell').map((c) => c.textContent);

beforeEach(() => { held = []; navigate.mockClear(); vi.stubGlobal('fetch', vi.fn(async () => answer())); });
afterEach(() => vi.unstubAllGlobals());

describe('the queue', () => {
  it('says how much there is, and names what ended with a link to what it made', async () => {
    serve(board({
      lanes: [
        { kind: 'report', running: 2, waiting: 40, retrying: 0, last: job(1, { application_name: 'shop-api' }) },
        { kind: 'analysis', running: 1, waiting: 3, retrying: 1 },
        { kind: 'notification', running: 0, waiting: 0, retrying: 0 },
      ],
      recent: [
        job(1, { application_id: 'a1', application_name: 'shop-api', run_id: 'r1', duration_ms: 3200 }),
        job(2, { kind: 'analysis', name: 'trivy', state: 'retry', attempt: 2, next_try_at: at(2.5), application_id: 'a2', application_name: 'billing', error: 'no answer in 30 s' }),
        job(3, { kind: 'notification', name: 'on-call', state: 'failed', attempt: 8 }),
        job(4, { name: '' }),
      ],
    }));
    const { container } = show(<JobsRoute />);
    expect(await screen.findByRole('status')).toHaveTextContent('3 running, 44 waiting');
    const lanes = screen.getAllByRole('listitem');
    expect(lanes.map((l) => l.textContent)).toEqual([
      expect.stringContaining('2 running, 40 waiting'), expect.stringContaining('1 running, 4 waiting'), expect.stringContaining('Nothing in the queue'),
    ]);
    expect(lanes[0]).toHaveTextContent('and 18 more');
    expect(lanes[0]).toHaveTextContent('Trivy report, shop-api');
    const rows = within(screen.getByRole('table')).getAllByRole('row').slice(1);
    expect(cells(rows[0]!)).toEqual(['Trivy report, shop-api', 'Reports', 'Done', '3 s', '3 min ago']);
    expect(screen.getByRole('link', { name: 'Trivy report, shop-api' })).toHaveAttribute('href', '/ingestion?sel=r1');
    expect(cells(rows[1]!)).toEqual(['Trivy, billingno answer in 30 s', 'SBOM analyses', 'Tries again in 3 min (2 of 8)', '', '3 min ago']);
    expect(screen.getByRole('link', { name: 'Trivy, billing' })).toHaveAttribute('href', '/applications/a2');
    expect(cells(rows[2]!).slice(0, 3)).toEqual(['on-call', 'Notifications', 'Failed, not tried again']);
    expect(cells(rows[3]!)[0]).toBe('Report'); // its tool is not known yet
    expect(await axe(container)).toHaveNoViolations();
  });

  it('says so when nothing ran, and when the server does not answer', async () => {
    serve(board());
    const { unmount } = show(<JobsRoute />);
    expect(await screen.findByRole('status')).toHaveTextContent('0 running, 0 waiting');
    expect(screen.getByText(/No job ended in the last day/)).toBeInTheDocument();
    unmount();
    answer = () => new Response(JSON.stringify({ title: 'The database did not answer in time. Try again in a moment.', status: 503, type: 'x' }), { status: 503, headers: { 'Content-Type': 'application/problem+json' } });
    show(<JobsRoute />);
    expect(await screen.findByText(/The database did not answer in time/)).toBeInTheDocument();
    expect(screen.queryByRole('status')).toBeNull();
  });
});

describe('the schedule', () => {
  const open = async (schedule: ScheduledTask[]) => {
    serve(board({ schedule }));
    const r = show(<JobsRoute tab="schedule" />);
    await screen.findByRole('tab', { name: 'Schedule', selected: true });
    return r;
  };

  it('tells a good run, a failure, one that is overdue, one that runs and one that never ran apart', async () => {
    const { container } = await open([
      task('deadlines'),
      task('compliance', { last_ok: false, reason: 'database', runs: [{ at: at(-5), ok: false }] }),
      task('retention', { state: 'late', next_at: at(-60), last_at: at(-420) }),
      task('feeds', { state: 'running' }),
      task('tickets', { last_at: undefined, last_ok: undefined, duration_ms: undefined, next_at: undefined, runs: [] }),
    ]);
    expect(screen.getByRole('status')).toHaveTextContent('1 of 5 tasks failed the last time. 1 of 5 tasks is overdue');
    const rows = within(screen.getByRole('table')).getAllByRole('row').slice(1).map(cells);
    expect(rows.map((r) => [r[0], r[1], r[3]])).toEqual([
      ['Risk scores and deadlinesEvery 15 min', '5 min agoTook 11 s', 'in 10 min'],
      ['Compliance snapshotsEvery 15 min', 'Failed 5 min agoThe database did not answer in time', 'in 10 min'],
      ['Removal of old dataEvery 15 min', '7 h agoTook 11 sWas due 1 h ago', 'Overdue'],
      ['Vulnerability feedsEvery 15 min', 'Running nowTook 11 s', 'in 10 min'],
      ['TicketsEvery 15 min', 'Not run yet', ''],
    ]);
    expect(await axe(container)).toHaveNoViolations();
  });

  it('says that all went well only when all did, and explains an empty list', async () => {
    const { unmount } = await open([task('deadlines'), task('tickets')]);
    expect(screen.getByRole('status')).toHaveTextContent(/^All 2 tasks ran as planned$/);
    unmount();
    await open([]);
    expect(screen.getByRole('status')).toHaveTextContent('This server keeps no record of its scheduled tasks');
  });

  it('draws a frequent task only from when it began to come round, and to its last run when it is late', async () => {
    const band = (c: HTMLElement) => { const r = c.querySelector('rect.fill-resolved')!; return [r.getAttribute('x'), r.getAttribute('width')].map((v) => Math.round(parseFloat(v!))); };
    const often = { every_seconds: 60, runs: [] };
    const a = await open([task('tickets', { ...often, steady_since: at(-180) })]);
    expect(band(a.container)).toEqual([25, 25]);
    a.unmount();
    const b = await open([task('tickets', { ...often, steady_since: at(-10_000) })]);
    expect(band(b.container)).toEqual([0, 50]);
    b.unmount();
    const c = await open([task('tickets', { ...often, steady_since: at(-10_000), last_at: at(-180), state: 'late' })]);
    expect(band(c.container)).toEqual([0, 25]);
  });
});

describe('the menu in the top bar', () => {
  it('counts what runs, and names it, the last one that ended and the next on the schedule', async () => {
    serve(board({
      lanes: [{ kind: 'report', running: 1, waiting: 4, retrying: 1 }],
      running: [job(9, { state: 'running', name: 'grype', application_name: 'shop-api' })],
      recent: [job(1, { state: 'failed' })],
      schedule: [task('tickets', { every_seconds: 60, next_at: at(0.5) }), task('retention', { next_at: at(90) }), task('deadlines', { next_at: at(9.5) })],
    }));
    show(<JobsMenu />);
    await userEvent.click(await screen.findByRole('button', { name: 'Jobs: 1 running, 5 waiting' }));
    const menu = await screen.findByRole('menu');
    expect(menu).toHaveTextContent('Grype report, shop-api');
    expect(menu).toHaveTextContent('5 more wait in the queue');
    expect(menu).toHaveTextContent('Trivy report3 min agoFailed, not tried again');
    expect(menu).toHaveTextContent('Risk scores and deadlinesin 10 min'); // not the one that comes round every minute
    await userEvent.click(within(menu).getByRole('menuitem', { name: 'Open all jobs' }));
    expect(navigate).toHaveBeenCalledWith({ to: '/jobs' });
  });

  it('is not there while the server does not answer', async () => {
    answer = () => new Response('{}', { status: 503 });
    const { container } = show(<JobsMenu />);
    await vi.waitFor(() => expect(fetch).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });
});

it('has a name for every task of the server', async () => {
  const { readFileSync } = await import('node:fs');
  const go = readFileSync('../internal/schedule/schedule.go', 'utf8');
  const ids = [...go.slice(go.indexOf('const ('), go.indexOf(')\n', go.indexOf('const ('))).matchAll(/= "(\w+)"/g)].map((m) => m[1]);
  expect(ids.length).toBeGreaterThan(10);
  expect(Object.keys(en.jobs.schedule).sort()).toEqual([...ids].sort());
});

describe('asking for work', () => {
  const calls = () => vi.mocked(fetch).mock.calls.filter(([, o]) => o?.method === 'POST').map(([u]) => String(u));
  const failed = () => board({ recent: [
    job(3, { kind: 'notification', name: 'on-call', state: 'failed', can_retry: true, reason: 'credentials' }),
    job(4, { state: 'failed', can_retry: false, error: 'sha256_mismatch' }),
    job(5, { kind: 'notification', name: 'chat', state: 'failed', can_retry: true, reason: 'from_a_newer_server' }),
  ] });

  it('says why a notification was not sent, to everyone, and offers another try to who may', async () => {
    serve(failed());
    const { unmount } = show(<JobsRoute />);
    expect(await screen.findByText('The credentials are missing or were not accepted')).toBeInTheDocument();
    expect(screen.getByText('The server log has the reason')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Try again/ })).toBeNull();
    unmount();

    held = ['integrations.manage'];
    const { container } = show(<JobsRoute />);
    expect(await screen.findAllByRole('button', { name: /Try again/ })).toHaveLength(2);
    expect(await axe(container)).toHaveNoViolations();
    serve(board({ recent: [job(3, { kind: 'notification', name: 'on-call' })] }));
    await userEvent.click(screen.getByRole('button', { name: 'Try again: on-call' }));
    expect(calls()).toEqual([expect.stringContaining('/api/v1/jobs/3/retry')]);
    await waitFor(() => expect(screen.queryByRole('button', { name: /Try again/ })).toBeNull()); // the list was read again
  });

  it('says what the server refused', async () => {
    held = ['feeds.sync'];
    serve(board({ schedule: [task('retention', { can_run: true }), task('tickets')] }));
    show(<JobsRoute tab="schedule" />);
    const run = await screen.findByRole('button', { name: 'Run now: Removal of old data' });
    expect(screen.getAllByRole('button', { name: /Run now/ })).toHaveLength(1);
    const list = answer;
    vi.mocked(fetch).mockImplementation(async (_, o) => (o?.method === 'POST'
      ? new Response(JSON.stringify({ title: 'Too many requests', status: 429, detail: 'Try again in 140 seconds.' }), { status: 429, headers: { 'Content-Type': 'application/problem+json' } })
      : list()));
    await userEvent.click(run);
    expect(await screen.findByRole('alert')).toHaveTextContent('Try again in 140 seconds.');
    expect(calls()).toEqual([expect.stringContaining('/api/v1/schedule/retention/run')]);
  });

  it('shows a task that was asked for, and no button to who may not', async () => {
    serve(board({ schedule: [task('retention', { can_run: false, requested_at: at(0) }), task('compliance', { can_run: true })] }));
    show(<JobsRoute tab="schedule" />);
    expect(await screen.findByText('Starts soon')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Run now/ })).toBeNull();
  });

  it('keeps the tab in the address', async () => {
    serve(board());
    show(<JobsRoute />);
    await userEvent.click(await screen.findByRole('tab', { name: 'Schedule' }));
    expect(navigate).toHaveBeenCalledWith({ to: '/jobs', search: { tab: 'schedule' }, replace: true });
  });
});
