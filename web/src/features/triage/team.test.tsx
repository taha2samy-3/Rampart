import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { appPage, finding, mockFetch, renderApp } from '@/test/helpers';
import { quoteValue, toggleFieldValue } from '@/lib/grammar';

afterEach(() => vi.unstubAllGlobals());

const withTeam = (i: number, team?: string, team_source?: string) => {
  const f = finding(i);
  return { ...f, finding: { ...f.finding, team, team_source } } as ReturnType<typeof finding>;
};
const sent = (calls: ReturnType<typeof mockFetch>, method: string, part: string) => {
  const c = calls.find((x) => x.method === method && x.url.includes(part));
  return c ? JSON.parse(c.body!) : undefined;
};
const inspector = async (row: ReturnType<typeof finding>, over = {}) => {
  const calls = mockFetch({ loggedIn: true, findings: [row], teams: [{ name: 'payments', open: 4 }], ...over });
  renderApp('/findings?sel=f-1');
  const insp = await screen.findByRole('complementary', { name: 'Finding details' });
  await within(insp).findByRole('heading', { name: 'Finding 1' });
  return { calls, insp };
};

// D264: which team answers for a finding, and who said so.
describe('the team of a finding', () => {
  it.each([
    ['payments', 'codeowners', 'payments (from CODEOWNERS)'],
    ['core', 'application', 'core (the team of the application)'],
    ['docs', 'manual', 'docs'],
    [undefined, 'manual', 'No team, a person said so'],
  ])('%s from %s reads "%s"', async (team, source, text) => {
    const { insp } = await inspector(withTeam(1, team, source));
    expect(within(insp).getByText(text)).toBeInTheDocument();
  });

  it('is not mentioned when nothing named one', async () => {
    const { insp } = await inspector(withTeam(1));
    expect(within(insp).queryByText('Team')).toBeNull();
  });

  it('is changed in the edit window, which suggests the teams in use', async () => {
    const { calls, insp } = await inspector(withTeam(1, 'core', 'application'));
    await userEvent.click(within(insp).getByRole('button', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit finding' });
    const field = within(dialog).getByLabelText('Team');
    expect(field).toHaveValue('core');
    await waitFor(() => expect(dialog.querySelector('datalist option')).toHaveValue('payments'));
    await userEvent.clear(field);
    await userEvent.type(field, ' payments ');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(sent(calls, 'PATCH', '/findings/f-1')).toEqual({ team: 'payments' }));
  });

  it('left as it is, is not sent', async () => {
    const { calls, insp } = await inspector(withTeam(1, 'core', 'application'));
    await userEvent.click(within(insp).getByRole('button', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit finding' });
    await userEvent.type(within(dialog).getByLabelText('Tags'), 'x');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(sent(calls, 'PATCH', '/findings/f-1')).toEqual({ tags: ['x'] }));
  });

  it('the timeline says who gave it to whom, and who took it away', async () => {
    const at = '2026-12-20T10:00:00Z';
    mockFetch({ loggedIn: true, findings: [withTeam(1)], events: [
      { id: 'e1', at, actor: 'user:sara@acme.example', type: 'team_changed', from: '', to: 'docs' },
      { id: 'e2', at, actor: 'user:sara@acme.example', type: 'team_changed', from: 'docs', to: '' },
      { id: 'e3', at, actor: 'user:sara@acme.example', type: 'owner_changed', from: 'omar@acme.example', to: '' },
    ] as never });
    renderApp('/findings?sel=f-1');
    expect(await screen.findByText(/gave it to the team docs/)).toBeInTheDocument();
    expect(screen.getByText(/said that no team has it/)).toBeInTheDocument();
    expect(screen.getByText(/took away its owner/)).toBeInTheDocument();
  });
});

describe('teams in the list of findings', () => {
  it.each([['payments', 'payments'], ['Nobody', '']])('gives the selected findings to "%s"', async (typed, team) => {
    const calls = mockFetch({ loggedIn: true, findings: [finding(1)] });
    renderApp('/findings');
    await userEvent.click(await screen.findByRole('checkbox', { name: 'Select Finding 1' }));
    await userEvent.click(screen.getByRole('button', { name: 'Change selected' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.type(within(dialog).getByLabelText('Team'), typed);
    await userEvent.click(within(dialog).getByRole('button', { name: 'Apply' }));
    await waitFor(() => expect(sent(calls, 'POST', '/findings/bulk')).toEqual({ ids: ['f-1'], patch: { team } }));
  });

  it('shows the team under the application, and filters by it', async () => {
    const calls = mockFetch({ loggedIn: true, findings: [withTeam(1, 'payments', 'codeowners'), withTeam(2)], teams: [{ name: 'Core Services', open: 9 }, { name: 'payments', open: 1 }] });
    renderApp('/findings');
    expect(await screen.findByTitle('Team payments')).toHaveTextContent('Team: payments');
    const box = await screen.findByRole('checkbox', { name: /Core Services/ });
    await userEvent.click(box);
    await waitFor(() => expect(calls.some((c) => decodeURIComponent(c.url).replaceAll('+', ' ').includes('team:"Core Services"'))).toBe(true));
    expect(await screen.findByRole('checkbox', { name: /Core Services/ })).toBeChecked();
    await userEvent.click(screen.getByRole('checkbox', { name: 'No team' }));
    await waitFor(() => expect(calls.some((c) => decodeURIComponent(c.url).replaceAll('+', ' ').includes('team:"Core Services",none'))).toBe(true));
  });

  it('offers no filter while no team is known', async () => {
    mockFetch({ loggedIn: true, findings: [finding(1)] });
    renderApp('/findings');
    await screen.findByRole('checkbox', { name: 'A fix is known' });
    expect(screen.queryByRole('checkbox', { name: 'No team' })).toBeNull();
  });

  it('a name is quoted when it needs to be, and is taken out in any spelling', () => {
    expect(quoteValue('payments')).toBe('payments');
    expect(quoteValue('Core Services')).toBe('"Core Services"');
    expect(quoteValue('a,b')).toBe('"a,b"');
    expect(quoteValue('>x')).toBe('">x"');
    expect(quoteValue('فريق')).toBe('فريق');
    expect(toggleFieldValue('team:PAYMENTS', 'team', 'payments')).toBe('');
    expect(toggleFieldValue('team:"core services",web', 'team', '"Core Services"')).toBe('team:web');
  });
});

describe('who gets the findings of an application', () => {
  const page = { loggedIn: true, role: 'maintainer', appPages: { 'app-1': appPage(1) } } as const;
  const region = () => screen.findByRole('region', { name: 'Who gets the findings' });

  it('is the CODEOWNERS file by default; a maintainer turns it off and chooses the team', async () => {
    const calls = mockFetch(page);
    const { container } = renderApp('/applications/app-1?tab=ownership');
    const box = await within(await region()).findByRole('checkbox', { name: 'Assign the findings from the CODEOWNERS file' });
    expect(box).toBeChecked();
    const save = within(await region()).getByRole('button', { name: 'Save' });
    expect(save).toBeDisabled(); // nothing to save yet
    await userEvent.click(box);
    expect(box).toHaveAccessibleDescription(/assigns nothing/);
    await userEvent.type(within(await region()).getByLabelText('Team of the application'), 'core');
    await userEvent.click(save);
    await waitFor(() => expect(sent(calls, 'PATCH', '/applications/app-1/ownership')).toEqual({ from_codeowners: false, assigned_team: 'core' }));
    expect(await screen.findByText('Saved. 3 findings changed.')).toBeInTheDocument();
    expect(await within(await region()).findByText(/^Changed by sara@acme\.example on /)).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('sends only what changed', async () => {
    const calls = mockFetch({ ...page, ownership: { from_codeowners: false, assigned_team: 'core' } });
    renderApp('/applications/app-1?tab=ownership');
    await userEvent.click(await within(await region()).findByRole('checkbox'));
    await userEvent.click(within(await region()).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(sent(calls, 'PATCH', '/applications/app-1/ownership')).toEqual({ from_codeowners: true }));
  });

  it.each(['viewer', 'triager'] as const)('a %s reads how it is, and changes nothing', async (role) => {
    mockFetch({ ...page, role, ownership: { from_codeowners: false } });
    renderApp('/applications/app-1?tab=ownership');
    expect(await within(await region()).findByText(/The CODEOWNERS file does not assign them\./)).toBeInTheDocument();
    expect(within(await region()).queryByRole('checkbox')).toBeNull();
    expect(within(await region()).queryByRole('button', { name: 'Save' })).toBeNull();
  });

  it('says that it could not be loaded, and the rest of the page stays', async () => {
    mockFetch({ ...page, ownership: 'error' });
    renderApp('/applications/app-1?tab=ownership');
    expect(await screen.findByText('Who gets the findings could not be loaded')).toBeInTheDocument();
    expect(await screen.findByText('No CODEOWNERS file yet.')).toBeInTheDocument();
  });
});
