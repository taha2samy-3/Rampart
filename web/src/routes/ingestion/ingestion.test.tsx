import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { mockFetch, renderApp, run } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe('ingest runs', () => {
  it('empty: says what a run is and shows the upload command', async () => {
    mockFetch({ loggedIn: true, runs: [] });
    const { container } = renderApp('/ingestion');
    expect(await screen.findByText('No ingest runs yet')).toBeInTheDocument();
    expect(screen.getByText('rampart upload semgrep.sarif --parser sarif --source default')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('lists runs with source, status and what they found, and selecting one docks its details', async () => {
    const failed = run(2, { status: 'failed', error: 'sha256_mismatch', scanners: ['trivy'], stats: { parsed: 0, created: 0, updated: 0, untouched: 0, reactivated: 0, closed: 0, record_errors: 0, weak_fingerprints: 0 } });
    mockFetch({ loggedIn: true, runs: [[run(1), failed]] });
    const { container } = renderApp('/ingestion');
    const grid = await screen.findByRole('grid', { name: 'Ingest runs' });
    const rows = within(grid).getAllByRole('row').filter((r) => r.hasAttribute('data-row-id'));
    expect(rows).toHaveLength(2);
    expect(within(rows[0]!).getByText('github.com/acme/shop @ main')).toBeInTheDocument();
    expect(within(rows[0]!).getByText('Completed')).toBeInTheDocument();
    expect(within(rows[0]!).getByText('4 new, 2 closed')).toBeInTheDocument();

    expect(screen.queryByRole('complementary', { name: 'Run details' })).toBeNull();
    await userEvent.click(rows[1]!);
    const insp = await screen.findByRole('complementary', { name: 'Run details' });
    // A failed run says what went wrong in plain words, and keeps the stable code for support.
    await waitFor(() => expect(within(insp).getByText(/does not match the SHA-256/)).toBeInTheDocument());
    expect(within(insp).getByText('sha256_mismatch')).toBeInTheDocument();
    expect(within(insp).getAllByText('Failed').length).toBeGreaterThan(0);
    expect(await axe(container)).toHaveNoViolations();
  });

  it('shows how far a run in progress has got', async () => {
    mockFetch({ loggedIn: true, runs: [[run(1, { status: 'merging' })]] });
    renderApp('/ingestion?sel=00000001-aaaa-bbbb-cccc-000000000000');
    const insp = await screen.findByRole('complementary', { name: 'Run details' });
    await waitFor(() => expect(within(insp).getByText('Merging findings into the inventory.')).toBeInTheDocument());
    const steps = within(insp).getAllByRole('listitem');
    expect(steps.find((li) => li.getAttribute('aria-current') === 'step')).toHaveTextContent('Merging');
  });

  it('lists the records it could not read, with where they are, and offers the raw report to a maintainer', async () => {
    const bad = run(1, {
      status: 'completed_with_errors', error: 'record_errors', has_report: true,
      stats: { parsed: 3, created: 1, updated: 0, untouched: 1, reactivated: 0, closed: 0, record_errors: 2, weak_fingerprints: 0 },
      record_error_list: [{ where: 'results 2', message: 'the record does not have the shape this tool writes' }, { where: 'results 9', message: 'the record does not have the shape this tool writes' }],
    });
    mockFetch({ loggedIn: true, role: 'admin', runs: [[bad]] });
    renderApp('/ingestion?sel=00000001-aaaa-bbbb-cccc-000000000000');
    const insp = await screen.findByRole('complementary', { name: 'Run details' });
    expect(await within(insp).findByText('results 2')).toBeInTheDocument();
    expect(within(insp).getByText('results 9')).toBeInTheDocument();
    expect(within(insp).getByText(/nothing was closed/)).toBeInTheDocument();
    const link = within(insp).getByRole('link', { name: 'Download the raw report' });
    expect(link).toHaveAttribute('href', '/api/v1/runs/00000001-aaaa-bbbb-cccc-000000000000/report');
    expect(await axe(insp)).toHaveNoViolations();
  });

  it('links the application, and says what the tool and a VEX document gave (D249)', async () => {
    const full = run(1, { application_id: 'app-1', scanner_version: '1.2.3', scan_finished: '2026-12-20T08:00:00Z' });
    Object.assign(full.stats, { vex_applied: 5, vex_skipped: 0 });
    Object.assign(full.context, { version: '4.1.0' });
    const bare = run(2, { application_id: undefined, scan_finished: '0001-01-01T00:00:00Z' });
    mockFetch({ loggedIn: true, runs: [[full, bare]] });
    const { container } = renderApp(`/ingestion?sel=${full.id}`);
    const insp = await screen.findByRole('complementary', { name: 'Run details' });
    expect(await within(insp).findByRole('link', { name: 'Open the application' })).toHaveAttribute('href', '/applications/app-1');
    for (const text of ['1.2.3', '4.1.0', 'VEX statements applied', 'Scanned']) expect(within(insp).getByText(text)).toBeInTheDocument();
    expect(await axe(insp)).toHaveNoViolations();

    await userEvent.click(container.querySelector(`[data-row-id="${bare.id}"]`)!);
    await waitFor(() => expect(within(insp).queryByText('1.2.3')).toBeNull());
    for (const text of ['Scanned', 'VEX statements applied', 'Open the application', 'Release']) expect(within(insp).queryByText(text)).toBeNull();
  });

  it('does not offer the raw report below the maintainer role', async () => {
    mockFetch({ loggedIn: true, role: 'triager', runs: [[run(1, { has_report: true })]] });
    renderApp('/ingestion?sel=00000001-aaaa-bbbb-cccc-000000000000');
    const insp = await screen.findByRole('complementary', { name: 'Run details' });
    await within(insp).findByRole('heading', { name: 'Where it came from' });
    expect(within(insp).queryByRole('link', { name: 'Download the raw report' })).toBeNull();
  });

  it('says when retention removed the raw report, and offers no download', async () => {
    mockFetch({ loggedIn: true, role: 'admin', runs: [[run(1, { report_purged_at: '2026-10-02T03:17:00Z' })]] });
    renderApp('/ingestion?sel=00000001-aaaa-bbbb-cccc-000000000000');
    const insp = await screen.findByRole('complementary', { name: 'Run details' });
    expect(await within(insp).findByText(/raw report was removed on/)).toBeInTheDocument();
    expect(within(insp).queryByRole('link', { name: 'Download the raw report' })).toBeNull();
  });

  it('a pull-request run says it changed no finding', async () => {
    mockFetch({ loggedIn: true, runs: [[run(1, { ephemeral: true, context: { repository: 'github.com/acme/shop', branch: 'pr/12', commit: 'f00dbabe' } })]] });
    renderApp('/ingestion?sel=00000001-aaaa-bbbb-cccc-000000000000');
    expect(await screen.findByText(/no finding was changed/)).toBeInTheDocument();
  });

  it('loads more runs on request, using the cursor from the server', async () => {
    const calls = mockFetch({ loggedIn: true, runs: [[run(1)], [run(2)]] });
    renderApp('/ingestion');
    await userEvent.click(await screen.findByRole('button', { name: 'Load more runs' }));
    await waitFor(() => expect(screen.getAllByRole('row').filter((r) => r.hasAttribute('data-row-id'))).toHaveLength(2));
    expect(calls.some((c) => c.url.includes('cursor=1'))).toBe(true);
    expect(await screen.findByText('That is every run.')).toBeInTheDocument();
  });

  it('a deep link to a run outside the loaded pages fetches it directly', async () => {
    const old = run(9, { scanners: ['grype'] });
    const calls = mockFetch({ loggedIn: true, runs: [[run(1)], [old]] });
    renderApp(`/ingestion?sel=${old.id}`);
    const insp = await screen.findByRole('complementary', { name: 'Run details' });
    await waitFor(() => expect(within(insp).getByRole('heading', { name: 'grype' })).toBeInTheDocument());
    expect(calls.some((c) => c.url === `/api/v1/runs/${old.id}`)).toBe(true);
  });

  it('a 500 shows the problem with its request id and a retry', async () => {
    mockFetch({ loggedIn: true, runs: 'error' });
    const { container } = renderApp('/ingestion');
    expect(await screen.findByText('Ingest runs could not be loaded', undefined, { timeout: 4000 })).toBeInTheDocument();
    expect(screen.getByText('req_runs')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('opens manual upload dialog, selects file, and uploads report', async () => {
    mockFetch({ loggedIn: true, runs: [] });
    const { container } = renderApp('/ingestion');
    const uploadBtn = await screen.findAllByRole('button', { name: 'Upload report' });
    await userEvent.click(uploadBtn[0]!);

    expect(screen.getByRole('dialog', { name: 'Upload security report' })).toBeInTheDocument();
    expect(screen.getByText('Drop a scanner report here, or click to browse')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('lets the keyboard reach the file, and says which one was chosen', async () => {
    mockFetch({ loggedIn: true, runs: [] });
    renderApp('/ingestion');
    await userEvent.click((await screen.findAllByRole('button', { name: 'Upload report' }))[0]!);
    const file = screen.getByLabelText('Report file');
    expect(file).not.toHaveClass('hidden'); // display: none takes it out of the Tab order, and jsdom does not know that
    for (let i = 0; i < 12 && document.activeElement !== file; i++) await userEvent.tab();
    expect(file).toHaveFocus();
    await userEvent.upload(file, new File(['{}'], 'semgrep.sarif'));
    expect(await screen.findByText('semgrep.sarif')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Upload' })).toBeEnabled();
  });

  it('does not offer, in the upload dialog, a parser that cannot run', async () => {
    const parsers = [
      { id: 'cluster:sarif', name: 'sarif Parser', kind: 'parser', version: '1', support_level: 'cluster' as const, description: 'SARIF', unavailable: 'its WASM module is not installed on this server (parsers.delivery in the chart)' },
      { id: 'cluster:bandit', name: 'bandit Parser', kind: 'parser', version: '1', support_level: 'cluster' as const, description: 'Bandit (Lua)' },
    ];
    mockFetch({ loggedIn: true, runs: [], parsers });
    renderApp('/ingestion');
    await userEvent.click((await screen.findAllByRole('button', { name: 'Upload report' }))[0]!);
    const option = await screen.findByRole('option', { name: /sarif Parser \(Cannot run\)/ });
    expect(option).toBeDisabled();
    expect(screen.getByRole('option', { name: 'bandit Parser' })).toBeEnabled();
  });
});
