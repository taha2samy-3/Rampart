import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { finding, findingGroup, mockFetch, renderApp } from '@/test/helpers';
import { daysLeft, standing, utcDay } from './progress';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const bodyOf = (calls: ReturnType<typeof mockFetch>, method: string, path: string) =>
  JSON.parse(calls.find((c) => c.method === method && c.url.startsWith(path))?.body ?? 'null');
const some = { open: 2, in_progress: 1, fixed: 4, dismissed: 1 };
const campaign = (over = {}) => findingGroup(1, { name: 'KEV first', member_count: 8, progress: some, due_on: utcDay(5), query: 'kev:true', ...over });

describe('where a campaign stands (D240)', () => {
  it('is worked out from its day and what is left, never from its pace', () => {
    expect(standing(campaign())).toBe('due');
    expect(standing(campaign({ due_on: utcDay() }))).toBe('due'); // it ends at the end of the day
    expect(standing(campaign({ due_on: utcDay(-1) }))).toBe('late');
    expect(standing(campaign({ due_on: utcDay(-1), progress: { open: 0, in_progress: 0, fixed: 1, dismissed: 0 } }))).toBe('done');
    expect(standing(campaign({ due_on: utcDay(-1), closed_at: '2026-11-10T10:00:00Z' }))).toBe('closed');
    expect(standing(campaign({ due_on: undefined }))).toBe('none');
    expect(standing(findingGroup(1))).toBe('none'); // empty is not done
    expect(daysLeft(utcDay(5))).toBe(5);
    expect(daysLeft(utcDay(-2))).toBe(-2);
  });
});

describe('starting a campaign from the findings list (D240)', () => {
  it('takes the findings that were picked, and opens the campaign', async () => {
    const calls = mockFetch({ loggedIn: true, role: 'admin', findings: [finding(1), finding(2)], groups: [findingGroup(9)] });
    renderApp('/findings');
    const grid = await screen.findByRole('grid');
    await userEvent.click(await within(grid).findByRole('checkbox', { name: 'Select Finding 1' }));
    await userEvent.click(screen.getByRole('button', { name: 'Start a campaign' }));
    const dialog = await screen.findByRole('dialog', { name: 'Start a campaign' });
    expect(within(dialog).getByText(/^The finding you picked/)).toBeInTheDocument();
    expect(await axe(dialog)).toHaveNoViolations();
    expect(within(dialog).getByRole('button', { name: 'Start campaign' })).toBeDisabled();
    await userEvent.type(within(dialog).getByLabelText('Name'), 'Before the audit');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Start campaign' }));
    await waitFor(() => expect(bodyOf(calls, 'POST', '/api/v1/groups')).toEqual({ name: 'Before the audit', description: '', due_on: utcDay(30), contact: '', finding_ids: ['f-1'] }));
    expect(await screen.findByRole('article', { name: 'Finding group detail' })).toBeInTheDocument();
  });

  it('takes the filter when everything that matches was picked', async () => {
    const calls = mockFetch({ loggedIn: true, role: 'admin', findings: [finding(1), finding(2), finding(3)] });
    renderApp('/findings?q=severity%3Ahigh&sel=f-1');
    const grid = await screen.findByRole('grid');
    await userEvent.click(await within(grid).findByRole('checkbox', { name: 'Select Finding 1' }));
    await userEvent.click(screen.getByRole('button', { name: 'Select all 3 matching' }));
    await userEvent.click(screen.getByRole('button', { name: 'Start a campaign' }));
    const dialog = await screen.findByRole('dialog', { name: 'Start a campaign' });
    await userEvent.type(within(dialog).getByLabelText('Name'), 'High');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Start campaign' }));
    await waitFor(() => expect(bodyOf(calls, 'POST', '/api/v1/groups')).toMatchObject({ name: 'High', q: 'severity:high' }));
    expect(bodyOf(calls, 'POST', '/api/v1/groups')).not.toHaveProperty('finding_ids');
  });

  it('is not offered to somebody who may only decide on findings', async () => {
    mockFetch({ loggedIn: true, role: 'triager', findings: [finding(1)] });
    renderApp('/findings');
    const grid = await screen.findByRole('grid');
    await userEvent.click(await within(grid).findByRole('checkbox', { name: 'Select Finding 1' }));
    expect(screen.getByRole('button', { name: 'Change selected' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Start a campaign' })).not.toBeInTheDocument();
  });
});

describe('the list and the page of a campaign (D240)', () => {
  it('puts the one that ends first on top, and says how far each is', async () => {
    mockFetch({ loggedIn: true, groups: [
      findingGroup(1, { name: 'Closed one', progress: some, due_on: utcDay(1), closed_at: '2026-11-12T10:00:00Z' }),
      findingGroup(2, { name: 'Plain group', progress: some }),
      findingGroup(3, { name: 'Later', progress: some, due_on: utcDay(9) }),
      findingGroup(4, { name: 'Late', progress: some, due_on: utcDay(-3) }),
      findingGroup(5, { name: 'Finished', progress: { open: 0, in_progress: 0, fixed: 3, dismissed: 0 }, due_on: utcDay(20) }),
      findingGroup(6, { name: 'Empty' }),
    ] });
    renderApp('/workflow?tab=groups');
    const table = await screen.findByRole('grid', { name: 'Finding groups table' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows.map((r) => r.textContent)).toEqual([
      expect.stringMatching(/^Late.*5 of 8 done3 days late/), expect.stringMatching(/^Later.*9 days left/), expect.stringMatching(/^Finished.*3 of 3 doneAll done/),
      expect.stringMatching(/^Plain group.*5 of 8 done—/), expect.stringMatching(/^Empty.*No findings/), expect.stringMatching(/^Closed one.*Closed/),
    ]);
    expect(within(rows[0]!).getByRole('img', { name: '4 fixed, 1 dismissed, 1 in progress, 2 not started' })).toBeInTheDocument();
    expect(await axe(table)).toHaveNoViolations();
  });

  it('shows the applications, the findings by name, and adds what matches now', async () => {
    const calls = mockFetch({ loggedIn: true, role: 'admin', findings: [finding(1)], groups: [campaign({ contact: 'https://chat.example/kev' })], groupFindings: { 'grp-1': ['f-1'] },
      groupApps: [{ id: 'a1', name: 'Checkout', slug: 'checkout', progress: some }, { id: 'a2', name: 'Search', slug: 'search', progress: { open: 0, in_progress: 0, fixed: 2, dismissed: 0 } }] });
    renderApp('/workflow?tab=groups&sel=grp-1');
    const page = await screen.findByRole('article', { name: 'Finding group detail' });
    const apps = await within(page).findByRole('table', { name: 'By application' });
    expect(within(apps).getByRole('row', { name: 'Checkout 3 5' })).toBeInTheDocument();
    expect(within(apps).getByRole('link', { name: 'Search' })).toHaveAttribute('href', expect.stringContaining('app%3Asearch'));
    expect(await within(page).findByRole('link', { name: 'Finding 1' })).toBeInTheDocument();
    expect(calls.some((c) => c.url.includes('group%3Agrp-1'))).toBe(true);
    expect(within(page).getByRole('link', { name: 'Ask about it' })).toHaveAttribute('href', 'https://chat.example/kev');
    expect(await axe(page)).toHaveNoViolations();
    await userEvent.click(within(page).getByRole('button', { name: 'Add what matches now' }));
    await waitFor(() => expect(bodyOf(calls, 'POST', '/api/v1/groups/grp-1/members')).toEqual({ q: 'kev:true' }));
    await userEvent.click(within(page).getByRole('button', { name: 'Close it' }));
    await waitFor(() => expect(bodyOf(calls, 'PATCH', '/api/v1/groups/grp-1')).toEqual({ closed: true }));
  });

  it('never follows a link that is not of the web or mail', async () => {
    mockFetch({ loggedIn: true, groups: [campaign({ contact: 'javascript:alert(1)' })] });
    renderApp('/workflow?tab=groups&sel=grp-1');
    await screen.findByRole('article', { name: 'Finding group detail' });
    expect(screen.queryByRole('link', { name: 'Ask about it' })).not.toBeInTheDocument();
  });

  it('says why a change was refused, and keeps what was written', async () => {
    mockFetch({ loggedIn: true, role: 'admin', groups: [campaign()], groupRefusal: 'the owner must be a member of this tenant' });
    renderApp('/workflow?tab=groups&sel=grp-1');
    await userEvent.click(await screen.findByRole('button', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit' });
    const owner = within(dialog).getByLabelText('Led by');
    await userEvent.clear(owner);
    await userEvent.type(owner, 'x@else.example');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(dialog).findByText('the owner must be a member of this tenant')).toBeInTheDocument();
    expect(owner).toHaveValue('x@else.example');
  });

  it('a closed one takes no findings, and can be opened again', async () => {
    const closed = campaign({ closed_at: '2026-11-12T10:00:00Z', closed_by: 'user:sara@acme.example' });
    const calls = mockFetch({ loggedIn: true, role: 'admin', findings: [finding(1)], groups: [closed] });
    renderApp('/workflow?tab=groups&sel=grp-1');
    expect(await screen.findByText(/^Closed on .* by sara@acme\.example\./)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add what matches now' })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Open it again' }));
    await waitFor(() => expect(bodyOf(calls, 'PATCH', '/api/v1/groups/grp-1')).toEqual({ closed: false }));
  });

  it('a viewer sees it and changes nothing', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', findings: [finding(1)], groups: [campaign()] });
    renderApp('/workflow?tab=groups&sel=grp-1');
    expect(await screen.findByRole('heading', { name: 'Progress' })).toBeInTheDocument();
    for (const name of ['Edit', 'Close it', 'Add what matches now', 'Delete group']) expect(screen.queryByRole('button', { name })).not.toBeInTheDocument();
  });
});

describe('the campaigns of a finding (D240)', () => {
  it('are named with the day they end', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', findings: [finding(1)], groupsOfFinding: [campaign()] });
    renderApp('/findings?sel=f-1');
    const part = await screen.findByRole('region', { name: 'Part of' });
    expect(within(part).getByRole('link', { name: 'KEV first' })).toHaveAttribute('href', expect.stringContaining('sel=grp-1'));
    expect(within(part).getByText('5 days left')).toBeInTheDocument();
  });

  it('are not mentioned when there is none', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', findings: [finding(1)] });
    renderApp('/findings?sel=f-1');
    await screen.findByRole('heading', { name: 'Reported by' });
    expect(screen.queryByText('Part of')).not.toBeInTheDocument();
  });
});
