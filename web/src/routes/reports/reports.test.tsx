import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import type { KeptReport, ReportSchedule } from '@/api/types';
import { app, mockFetch, renderApp } from '@/test/helpers';

afterEach(() => vi.unstubAllGlobals());

const schedule = (over: Partial<ReportSchedule> = {}): ReportSchedule => ({
  namespace: 'acme', name: 'monthly', title: 'Monthly report', schedule: '0 7 1 * *', days: 30, connectors: ['mail'], next: '2027-01-01T07:00:00Z', ...over,
});
const kept = (over: Partial<KeptReport> = {}): KeptReport => ({
  id: 'r-1', reference: 'SR-2026-12-01-0000000A', source: 'acme/monthly', title: 'Monthly report', due_at: '2026-12-01T07:00:00Z', from: '2026-11-01T07:00:00Z', to: '2026-12-01T07:00:00Z',
  connectors: ['mail'], size: 57464, created_at: '2026-12-01T07:00:10Z', ...over,
});

describe('the reports page', () => {
  it('makes one now, about all applications or one, for the period that is chosen', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', apps: [app(1)] });
    renderApp('/reports');
    const link = await screen.findByRole('link', { name: 'Download PDF' });
    expect(link).toHaveAttribute('href', '/api/v1/reports/pdf?days=30');
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Period' }), 'Last 90 days');
    await screen.findByRole('option', { name: app(1).name });
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Application' }), app(1).name);
    expect(link).toHaveAttribute('href', `/api/v1/reports/pdf?days=90&application=${app(1).id}`);
  });

  it('shows how to schedule one when none is', async () => {
    mockFetch({ loggedIn: true });
    const { container } = renderApp('/reports');
    expect(await screen.findByText(/kind: ScheduledReport/)).toBeInTheDocument();
    expect(screen.getByText('No scheduled report was made yet.')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('says when each comes next, what it is about and who sends it', async () => {
    mockFetch({ loggedIn: true, reports: { schedules: [
      schedule(),
      schedule({ name: 'board', title: '', suspended: true, next: undefined, applications: ['Payments', 'Shop'], connectors: ['mail', 'chat'] }),
      schedule({ name: 'broken', title: 'Broken one', next: undefined, error: 'spec.schedule: on no day' }),
    ] } });
    renderApp('/reports');
    const region = await screen.findByRole('region', { name: 'On a schedule' });
    const [monthly, board, broken] = within(region).getAllByRole('listitem') as [HTMLElement, HTMLElement, HTMLElement];
    expect(monthly).toHaveTextContent(/Next on .*2027/);
    expect(monthly).toHaveTextContent('The last 30 days of all applications. Sent with mail. 0 7 1 * *');
    expect(board).toHaveTextContent('Suspended');
    expect(board).toHaveTextContent('The last 30 days of Payments, Shop. Sent with mail, chat.');
    expect(within(broken).getByRole('alert')).toHaveTextContent('on no day');
    expect(broken).toHaveTextContent('Not in force');
  });

  it('gives back what was sent, and says why one was not made', async () => {
    mockFetch({ loggedIn: true, reports: { items: [kept(), kept({ id: 'r-2', reference: 'SR-2026-12-01-0000000B', title: 'Weekly', size: 0, error: 'there is no application Shop' })] } });
    const { container } = renderApp('/reports');
    const table = await screen.findByRole('table', { name: 'Sent before' });
    const links = within(table).getAllByRole('link');
    expect(links).toHaveLength(1);
    expect(links[0]).toHaveAttribute('href', '/api/v1/reports/r-1/pdf');
    expect(links[0]).toHaveAccessibleName(/Monthly report.*2026/);
    // The report calls itself this, and somebody who has it on paper looks for it here.
    expect(within(table).getByRole('row', { name: /Monthly report/ })).toHaveTextContent('SR-2026-12-01-0000000A');
    const failed = within(table).getByRole('row', { name: /Weekly/ });
    expect(failed).toHaveTextContent('there is no application Shop');
    expect(failed).toHaveTextContent('Not made');
    expect(failed).not.toHaveTextContent('SR-');
    expect(await axe(container)).toHaveNoViolations();
  });

  it('says when the list cannot be read, and still makes one now', async () => {
    mockFetch({ loggedIn: true, reports: 'error' });
    renderApp('/reports');
    expect(await screen.findByText('The reports could not be loaded')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Download PDF' })).toBeInTheDocument();
  });
});
