import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { app, appPage, mockFetch, overviewData, renderApp, tenantCharts } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe('overview', () => {
  it('opens with what changed and what is overdue, not with a row of numbers', async () => {
    mockFetch({ loggedIn: true });
    const { container } = renderApp('/overview');
    expect(await screen.findByRole('heading', { name: 'What changed in the last day' })).toBeInTheDocument();
    expect(screen.getByText('12 new, 3 reopened, 7 fixed.')).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Past their deadline' })).toBeInTheDocument();
    expect(screen.getByText('Hard-coded JWT signing secret')).toBeInTheDocument();
    expect(screen.getByText(/overdue by \d+ days/)).toBeInTheDocument();
    expect(screen.getByText('14 findings are past their deadline; the 1 longest overdue are listed.')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  describe('what is assigned to the reader', () => {
    const yours = async () => screen.findByRole('region', { name: 'Assigned to you' });

    it('counts the open ones and the late ones, and links to each list', async () => {
      const calls = mockFetch({ loggedIn: true, mine: { open: 7, late: 2 } });
      renderApp('/overview');
      const s = await yours();
      expect(await within(s).findByText('2 are past their deadline.')).toBeInTheDocument();
      expect(s).toHaveTextContent('7 open findings.');
      const q = (name: string) => new URL(within(s).getByRole('link', { name }).getAttribute('href')!, 'http://x').searchParams.get('q');
      expect(q('See them')).toBe('owner:me state:open,under_investigation,affected');
      expect(q('See the late ones')).toBe('owner:me state:open,under_investigation,affected sla:breached');
      // Counted by the server over everything, not from a page of findings
      expect(calls.filter((c) => c.url.includes('owner')).every((c) => new URL(c.url, 'http://x').searchParams.get('limit') === '1')).toBe(true);
    });

    it('says one in the singular, and that nothing is late', async () => {
      mockFetch({ loggedIn: true, mine: { open: 1, late: 0 } });
      renderApp('/overview');
      const s = await yours();
      expect(await within(s).findByText('None is past its deadline.')).toBeInTheDocument();
      expect(s).toHaveTextContent('1 open finding.');
      expect(within(s).queryByRole('link', { name: 'See the late ones' })).toBeNull();
    });

    it('says when nothing is, and does not ask for the late ones', async () => {
      const calls = mockFetch({ loggedIn: true, mine: { open: 0, late: 0 } });
      renderApp('/overview');
      expect(await screen.findByText('No open finding is assigned to you.')).toBeInTheDocument();
      expect(calls.some((c) => c.url.includes('breached'))).toBe(false);
    });

    it('says that a count is a part when the server stopped counting', async () => {
      mockFetch({ loggedIn: true, mine: { open: 10000, late: 10000, more: true } });
      renderApp('/overview');
      expect(await within(await yours()).findByText('10,000+ are past their deadline.')).toBeInTheDocument();
    });

    it('never shows a failure as nothing', async () => {
      mockFetch({ loggedIn: true, mine: 'error' });
      renderApp('/overview');
      expect(await screen.findByText('What is assigned to you could not be counted')).toBeInTheDocument();
      expect(screen.queryByText('No open finding is assigned to you.')).toBeNull();
      expect(screen.getByRole('heading', { name: 'Past their deadline' })).toBeInTheDocument(); // the rest of the page stays
    });
  });

  it('says how the deadlines are going and what is open, in words', async () => {
    mockFetch({ loggedIn: true });
    renderApp('/overview');
    expect(await screen.findByText('75% of findings were resolved within their deadline in the last 90 days.')).toBeInTheDocument();
    expect(screen.getByText('Open now: 2 critical, 5 high, 9 medium, 4 low.')).toBeInTheDocument();
  });

  it('draws the whole tenant as an application is drawn, with every number in words (D247)', async () => {
    mockFetch({ loggedIn: true });
    const { container } = renderApp('/overview');
    expect(await screen.findByText(/^Today: 2 critical, 5 high, 9 medium, 4 low open/)).toBeInTheDocument();
    expect(screen.getByText(/^90 new and 45 fixed in 13 weeks: 45 more arrived than were fixed/)).toBeInTheDocument();
    const row = (region: string, text: string) => within(screen.getByRole('region', { name: region })).getByText(text).closest('li')!;
    expect(row('How long open findings have waited', 'Over 180 days')).toHaveTextContent('Over 180 days1');
    expect(row('When open findings are due', 'In 8 to 30 days')).toHaveTextContent('In 8 to 30 days3');
    expect(row('When open findings are due', 'Clock paused')).toHaveTextContent('Clock paused1');
    expect(screen.queryByText('No deadline')).toBeNull();
    expect(screen.getByText('8.3 days on average, 6 fixed')).toBeInTheDocument();
    expect(row('Late findings by application', 'Application 1')).toHaveTextContent('Application 113 of 15 open');
    expect(row('Late findings by team', 'payments')).toHaveTextContent('payments13 of 15 open');
    expect(row('Late findings by team', 'No team named')).toHaveTextContent('No team named1 of 5 open');
    expect(await axe(container)).toHaveNoViolations();
  });

  it('shows the posture score as a half circle, and in words what takes points off', async () => {
    const old = new Date(Date.now() - 20 * 86_400_000).toISOString().slice(0, 10);
    const today = new Date().toISOString().slice(0, 10);
    const row = (snapshot_date: string, posture_score: number) => ({ id: snapshot_date, snapshot_date, critical: 0, high: 0, medium: 0, low: 0, info: 0, posture_score, components_total: 0, components_outdated: 0, created_at: '' });
    mockFetch({ loggedIn: true, snapshots: [row(today, 111), row(old, 650)] });
    renderApp('/overview');
    expect(await screen.findByRole('img', { name: 'Posture score 620 of 1000' })).toBeInTheDocument();
    const part = (name: string) => within(screen.getByRole('region', { name: 'Posture score' })).getByText(name).closest('li')!;
    expect(part('Points left')).toHaveTextContent('Points left620');
    expect(part('Lost to open findings')).toHaveTextContent('303');
    expect(part('Lost to missed deadlines')).toHaveTextContent('37');
    expect(part('Lost to applications not scanned')).toHaveTextContent('40');
    expect(await screen.findByText(/^Higher is better\. Down 30 since /)).toBeInTheDocument(); // against the oldest day, not today's count
  });

  it('a score with nothing to compare it with claims no change, and a full one is one arc', async () => {
    mockFetch({ loggedIn: true, overview: overviewData({ posture_score: 1000, posture_loss: { open_findings: 0, deadlines: 0, not_scanned: 0 } }) });
    renderApp('/overview');
    const chart = await screen.findByRole('img', { name: 'Posture score 1000 of 1000' });
    expect(chart.querySelectorAll('path')).toHaveLength(1);
    expect(screen.getByText('Higher is better.')).toBeInTheDocument();
    expect(screen.queryByText(/since/)).toBeNull();
  });

  it('a number that asks for work leads to its findings', async () => {
    mockFetch({ loggedIn: true });
    renderApp('/overview');
    const q = (name: string) => new URL(screen.getByRole('link', { name }).getAttribute('href')!, 'http://x').searchParams.get('q');
    await screen.findByRole('region', { name: 'When open findings are due' });
    expect(q('Past the deadline')).toBe('sla:breached');
    expect(q('In 7 days')).toBe('sla:due:7d');

  });

  it('another period is read again', async () => {
    const calls = mockFetch({ loggedIn: true });
    renderApp('/overview');
    await userEvent.selectOptions(await screen.findByRole('combobox', { name: 'Period' }), 'Last 30 days');
    await waitFor(() => expect(calls.some((c) => c.url.includes('/api/v1/dashboards/charts?days=30'))).toBe(true));
    expect(await screen.findByText(/^30 new and 15 fixed in 5 weeks/)).toBeInTheDocument();
  });

  it('shows the posture score of each day, and says when there is none yet', async () => {
    const day = (d: number, score: number) => ({ id: `s${d}`, snapshot_date: `2026-11-${d}`, critical: 0, high: 0, medium: 0, low: 0, info: 0, posture_score: score, components_total: 0, components_outdated: 0, created_at: '' });
    mockFetch({ loggedIn: true, snapshots: [day(12, 760), day(11, 730), day(10, 700)] });
    const { unmount } = renderApp('/overview');
    expect(await screen.findByText('Latest: score 760.')).toBeInTheDocument();
    expect(screen.getByText('up 60')).toBeInTheDocument();
    unmount();
    mockFetch({ loggedIn: true });
    renderApp('/overview');
    expect(await screen.findByText('The first score is counted within a day.')).toBeInTheDocument();
  });

  it('charts that cannot be read say so and leave the rest of the page', async () => {
    mockFetch({ loggedIn: true, charts: 'error' });
    renderApp('/overview');
    expect(await screen.findByText('The charts could not be read')).toBeInTheDocument();
    expect(screen.getByText('req_ch')).toBeInTheDocument();
    expect(screen.getByText('Hard-coded JWT signing secret')).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Late findings by team' })).toBeNull();
  });

  it('a tenant with nothing yet has a sentence and not empty axes', async () => {
    mockFetch({ loggedIn: true, charts: tenantCharts(90, {
      points: tenantCharts().points.map((p) => ({ ...p, critical: 0, high: 0, medium: 0, low: 0, new: 0, fixed: 0 })), mttr: [], late_applications: [], late_teams: [],
    }) });
    renderApp('/overview');
    expect(await screen.findByText('No finding was open in this period.')).toBeInTheDocument();
    expect(screen.queryByRole('figure', { name: /Open findings by band/ })).toBeNull();
    expect(screen.getAllByText('Nothing is past its deadline.')).toHaveLength(2);
    expect(screen.getByText('Nothing was fixed in the last 90 days.')).toBeInTheDocument();
  });

  it('ranks the applications by risk and lists the ones not scanned lately', async () => {
    mockFetch({ loggedIn: true });
    renderApp('/overview');
    const ranked = await screen.findByRole('heading', { name: 'Applications by risk' });
    const list = ranked.closest('section')!;
    const items = within(list).getAllByRole('listitem');
    expect(items).toHaveLength(2);
    expect(within(items[0]!).getByRole('link', { name: 'Application 1' })).toHaveAttribute('href', '/applications/app-1');
    expect(within(items[0]!).getByText('2 critical, 5 high, 1 low')).toBeInTheDocument();
    const gaps = screen.getByRole('heading', { name: 'Not scanned lately' }).closest('section')!;
    expect(within(gaps).getByText('Never scanned')).toBeInTheDocument();
  });

  it('empty states say so plainly', async () => {
    mockFetch({
      loggedIn: true,
      overview: overviewData({ changes: { since: '2026-11-11T10:00:00Z', new: 0, reopened: 0, fixed: 0 }, open: { critical: 0, high: 0, medium: 0, low: 0 }, overdue: [], overdue_total: 0, sla: { within: 0, late: 0, breached: 0 }, top_apps: [], coverage_gaps: [] }),
    });
    renderApp('/overview');
    expect(await screen.findByText('Nothing is past its deadline.')).toBeInTheDocument();
    expect(screen.getByText('No application has an open finding.')).toBeInTheDocument();
    expect(screen.getByText('Every application was scanned in the last 14 days.')).toBeInTheDocument();
    expect(screen.getByText('No finding has had a deadline yet.')).toBeInTheDocument();
    expect(screen.queryByText('See the new findings')).toBeNull();
  });

  it('a 500 shows the problem with its request id and a retry', async () => {
    mockFetch({ loggedIn: true, overview: 'error' });
    const { container } = renderApp('/overview');
    expect(await screen.findByText('The overview could not be loaded', undefined, { timeout: 4000 })).toBeInTheDocument();
    expect(screen.getByText('req_ov')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });
});

describe('applications', () => {
  it('lists applications with what is open, the risk, the deadlines past and the last scan', async () => {
    mockFetch({ loggedIn: true, apps: [app(1), app(2, { name: 'Ghost', open: { critical: 0, high: 0, medium: 0, low: 0 }, risk_score: 0, exposure_count: 0, sla_breached: 0, last_scan: undefined })] });
    const { container } = renderApp('/applications');
    const grid = await screen.findByRole('grid', { name: 'Applications' });
    const rows = within(grid).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(2);
    expect(within(rows[0]!).getByText('Application 1')).toBeInTheDocument();
    expect(within(rows[0]!).getByText('2 critical, 5 high, 1 low')).toBeInTheDocument();
    expect(within(rows[0]!).getByText('870')).toBeInTheDocument();
    expect(within(rows[1]!).getByText('None open')).toBeInTheDocument();
    expect(within(rows[1]!).getByText('Never scanned')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('a row opens the application page, which says where it stands', async () => {
    const recent = new Date(Date.now() - 3_600_000).toISOString();
    const old = new Date(Date.now() - 45 * 86_400_000).toISOString();
    const scan_coverage = [
      { category: 'sast', scanners: ['semgrep'], last_scan: recent, open: { critical: 1, high: 2 } },
      { category: 'sca', scanners: [], open: {} },
      { category: 'iac', scanners: ['checkov'], last_scan: old, open: {} },
    ];
    mockFetch({ loggedIn: true, apps: [app(1)], appPages: { 'app-1': appPage(1, { scan_coverage }) } });
    const { history, container } = renderApp('/applications');
    await userEvent.click(await screen.findByText('Application 1'));
    await waitFor(() => expect(history.location.pathname).toBe('/applications/app-1'));
    expect(await screen.findByRole('heading', { name: 'Application 1', level: 1 })).toBeInTheDocument();
    expect(screen.getByText(/2 critical, 5 high, 1 low\./)).toBeInTheDocument();
    expect(screen.getByText('Highest risk score: 870. 7 critical or high.')).toBeInTheDocument();
    expect(screen.getByText('60% of findings were resolved within their deadline in the last 90 days.')).toBeInTheDocument();
    // D93: the deadlines and the time to fix are bars whose parts are named in words beside them
    expect(screen.getByText('resolved in time')).toBeInTheDocument();
    expect(screen.getByText('still open past the deadline')).toBeInTheDocument();
    expect(screen.getByText('6.5 days on average, 4 fixed')).toBeInTheDocument();
    // the trend: one panel per band and the arrivals against the fixes, with the numbers in words
    expect(await screen.findByText(/^Today: \d+ critical, \d+ high/)).toBeInTheDocument();
    expect(screen.getByText(/new and \d+ fixed in \d+ weeks/)).toBeInTheDocument();
    expect(screen.getByText('Over 180 days')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'SQL injection in order search' })).toBeInTheDocument();
    expect(within(screen.getByRole('table', { name: 'By asset and scanner' })).getByText('semgrep')).toBeInTheDocument();
    // D101: one row per kind of testing; the gap and the stale scan are said in words, not only shown
    expect(screen.getByText('2 of 3 kinds of testing have run. Not scanned: Dependencies (SCA). Older than 30 days: Infrastructure as code.')).toBeInTheDocument();
    // the radar: neutral, fixed axis order, the gap named on its spoke; its label is the same sentence
    expect(screen.getByRole('img', { name: '2 of 3 kinds of testing have run. Not scanned: Dependencies (SCA).' })).toBeInTheDocument();
    expect(screen.getByText('not scanned')).toBeInTheDocument();
    const cov = screen.getByRole('table', { name: 'Scan coverage' });
    const sca = within(cov).getByText('Dependencies (SCA)').closest('tr')!;
    expect(within(sca).getByText('Not scanned')).toBeInTheDocument();
    const sast = within(cov).getByText('Code (SAST)').closest('tr')!;
    expect(within(sast).getByText('1 critical, 2 high')).toBeInTheDocument();
    expect(within(sast).getByRole('img', { name: '1 critical, 2 high' })).toBeInTheDocument();
    expect(within(within(cov).getByText('Infrastructure as code').closest('tr')!).getByText(/, stale$/)).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('an application that does not exist says so, and leads back to the list', async () => {
    mockFetch({ loggedIn: true, appPages: {} });
    renderApp('/applications/nope');
    expect(await screen.findByText('The application could not be loaded')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'All applications' })).toHaveAttribute('href', '/applications');
  });

  it('no applications yet says how they come', async () => {
    mockFetch({ loggedIn: true, apps: [] });
    renderApp('/applications');
    expect(await screen.findByText('No applications yet')).toBeInTheDocument();
  });

  it('a 500 shows the problem with its request id', async () => {
    mockFetch({ loggedIn: true, apps: 'error' });
    renderApp('/applications');
    expect(await screen.findByText('Applications could not be loaded', undefined, { timeout: 4000 })).toBeInTheDocument();
    expect(screen.getByText('req_apps')).toBeInTheDocument();
  });
});

describe('overview: scan coverage gaps (B6)', () => {
  const row = (id: number, missing: string[], team?: string, team_source?: string) => ({
    application_id: `app-${id}`, slug: `app-${id}`, name: `Application ${id}`, team, team_source,
    covered_categories: ['container', 'sast', 'sca', 'secret'].filter((c) => !missing.includes(c)), missing_categories: missing,
  });
  const section = async () => (await screen.findByRole('heading', { name: 'Scan coverage gaps (last 30 days)' })).closest('section')!;

  it('lists the applications with gaps, with their team, and only those', async () => {
    mockFetch({ loggedIn: true, coverage: [row(1, ['container', 'secret'], 'payments-team'), row(2, []), row(3, ['sca'])] });
    renderApp('/overview');
    const s = await section();
    const items = await within(s).findAllByRole('listitem');
    expect(items).toHaveLength(2);
    expect(within(items[0]!).getByRole('link', { name: 'Application 1' })).toHaveAttribute('href', '/applications/app-1');
    expect(within(items[0]!).getByText('payments-team')).toBeInTheDocument();
    expect(within(items[0]!).getByText('Missing: container, secret')).toBeInTheDocument();
    expect(within(s).queryByText('Application 2')).not.toBeInTheDocument();
  });

  it('says when the team is the owner of the Backstage entity, and only then (D193)', async () => {
    mockFetch({ loggedIn: true, coverage: [
      row(1, ['sca'], 'group:default/payments', 'backstage'),
      row(2, ['sca'], 'platform', 'resource'),
      row(3, ['sca']),
    ] });
    renderApp('/overview');
    const items = await within(await section()).findAllByRole('listitem');
    expect(items).toHaveLength(3);
    expect(within(items[0]!).getByText('group:default/payments')).toBeInTheDocument();
    expect(within(items[0]!).getByText('(owner in Backstage)')).toBeInTheDocument();
    expect(within(items[1]!).getByText('platform')).toBeInTheDocument();
    expect(within(items[1]!).queryByText(/Backstage/)).not.toBeInTheDocument();
    expect(within(items[2]!).queryByText(/Backstage/)).not.toBeInTheDocument();
  });

  it('says every application is covered only when there are applications and none has a gap', async () => {
    mockFetch({ loggedIn: true, coverage: [row(1, []), row(2, [])] });
    renderApp('/overview');
    expect(await within(await section()).findByText('Every application has recent SAST, SCA, secret, and container scans.')).toBeInTheDocument();
  });

  it('with no applications it does not claim they are covered', async () => {
    mockFetch({ loggedIn: true, coverage: [] });
    renderApp('/overview');
    const s = await section();
    expect(await within(s).findByText('No applications yet: nothing to measure.')).toBeInTheDocument();
    expect(within(s).queryByText(/Every application/)).not.toBeInTheDocument();
  });

  it('a server that cannot read coverage says so (501), not that all is covered', async () => {
    mockFetch({ loggedIn: true, coverageStatus: 501 });
    renderApp('/overview');
    const s = await section();
    expect(await within(s).findByText('Scan coverage is not available on this server.', undefined, { timeout: 4000 })).toBeInTheDocument();
    expect(within(s).queryByText(/Every application/)).not.toBeInTheDocument();
  });

  it('a failure is a failure, not "not available"', async () => {
    mockFetch({ loggedIn: true, coverageStatus: 500 });
    renderApp('/overview');
    const s = await section();
    expect(await within(s).findByText('Scan coverage could not be loaded. Reload the page to try again.', undefined, { timeout: 4000 })).toBeInTheDocument();
    expect(within(s).queryByText(/Every application/)).not.toBeInTheDocument();
  });
});
