import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import type { ReportIngestItem } from '@/api/types';
import { mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const RUN = '00000001-aaaa-bbbb-cccc-000000000000';
const report = (over: Partial<ReportIngestItem> = {}): ReportIngestItem => ({
  name: 'nightly', namespace: 'team', application: 'shop', parser: 'tool', object_key: 'tenants/x/nightly.json', state: 'started',
  run_id: RUN, run_status: 'completed', updated_at: '2026-12-23T10:00:00Z', ...over,
});
const without = (over: Partial<ReportIngestItem>) => report({ run_id: undefined, run_status: undefined, ...over });

async function open(scenario: Parameters<typeof mockFetch>[0], at = '/ingestion') {
  mockFetch({ loggedIn: true, role: 'viewer', ...scenario });
  const view = renderApp(at);
  await userEvent.click(await screen.findByRole('tab', { name: 'From storage' }));
  return view;
}
const rowOf = async (name: string) => (await screen.findByText(name)).closest('tr')!;

describe('the reports asked for from object storage (D249)', () => {
  it('says what a ReportIngest is when there is none', async () => {
    const { container } = await open({});
    expect(await screen.findByText('No report was asked for from storage')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('shows the report, and opens the run it became', async () => {
    const { container } = await open({ reportIngests: [report()] }, `/ingestion?sel=${RUN}`);
    const row = await rowOf('nightly');
    for (const text of ['tenants/x/nightly.json', 'shop', 'tool', 'Completed']) expect(row).toHaveTextContent(text);
    expect(screen.queryByText(/kubectl describe/)).not.toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
    // The run was already the picked one: the link must still leave this tab.
    await userEvent.click(within(row).getByRole('link', { name: 'Open the run of nightly' }));
    expect(screen.getByRole('tab', { name: 'Runs' })).toHaveAttribute('aria-selected', 'true');
    expect(await screen.findByRole('complementary', { name: 'Run details' })).toBeInTheDocument();
  });

  it('has no link once retention has removed the run', async () => {
    await open({ reportIngests: [report({ run_status: undefined })] });
    const row = await rowOf('nightly');
    expect(row).toHaveTextContent('Its run was removed when its retention period ended.');
    expect(within(row).queryByRole('link')).not.toBeInTheDocument();
  });

  it('says why there is no run, and whether it is tried again', async () => {
    await open({
      reportIngests: [
        report({ name: 'good' }),
        without({ name: 'missing', state: 'waiting', reason: 'ObjectNotFound', message: 'technical words' }),
        without({ name: 'broken', state: 'refused', reason: 'InvalidSpec', message: 'parser is required', object_key: undefined }),
        without({ name: 'strange', state: 'waiting', reason: 'Melted', message: 'the disk melted' }),
        without({ name: 'fresh', state: 'pending' }),
      ],
    });
    const missing = await rowOf('missing');
    expect(missing).toHaveTextContent('There is no report under this key yet.It is tried again.');
    expect(missing).not.toHaveTextContent('technical words');
    expect(await rowOf('broken')).toHaveTextContent('The resource is not valid.parser is required' + 'It is not tried again until the resource changes.');
    expect(await rowOf('strange')).toHaveTextContent('The run could not be started.the disk melted');
    expect(await rowOf('fresh')).toHaveTextContent('The server has not looked at it yet.');
    expect(screen.getByText('kubectl describe reportingest missing -n team')).toBeInTheDocument();
  });

  it('says that loading failed, and offers to try again', async () => {
    await open({ reportIngestsFail: true });
    expect(await screen.findByText('The reports asked for from storage could not be loaded')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /retry|again/i })).toBeInTheDocument();
  });
});
