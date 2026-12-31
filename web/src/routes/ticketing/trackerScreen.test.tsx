import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import type { ActionField, Finding, PageAction, PageContent, TrackerChoice, TrackerMapping, TrackerScreen, TrackerScreenKind } from '@/api/types';
import { mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const choice = (id: string, name: string, exact = false, hint?: string): TrackerChoice => ({ id, name, exact, hint });
const mapped = (kind: TrackerMapping['kind'], source: string, more: Partial<TrackerMapping> = {}): TrackerMapping => ({ kind, source, target: 'T', target_name: 'Chosen one', origin: 'screen', by: 'user:sara@acme.example', at: '2026-12-30T10:00:00Z', ...more });
const people = (...rows: TrackerScreenKind['rows']): TrackerScreenKind => ({ kind: 'person', title: 'Assignee', help: 'Who gets the ticket.', when_empty: 'The ticket has no assignee.', automatic: true, more: false, rows });
const severities = (...rows: TrackerScreenKind['rows']): TrackerScreenKind => ({ kind: 'severity', title: 'Priority', when_empty: 'The platform sets its default.', automatic: false, more: false, rows });
const screenOf = (...kinds: TrackerScreenKind[]): TrackerScreen => ({ name: 'jira', supported: true, place: 'jira.example, project SEC', preview: true, kinds, pages: [] });
type Setup = NonNullable<NonNullable<Parameters<typeof mockFetch>[0]>['trackerScreen']>;
const open = (trackerScreen: Setup, path = '/ticketing/jira', more: object = {}) => {
  const calls = mockFetch({ loggedIn: true, role: 'admin', trackerScreen, ...more });
  return { calls, ...renderApp(path) };
};
const sent = (calls: ReturnType<typeof mockFetch>, part: string) => calls.filter((c) => c.url.includes(`/ticket-trackers/jira/${part}`)).map((c) => (c.body ? JSON.parse(String(c.body)) as Record<string, unknown> : {}));
const row = async (name: string, table = 'People') => within(await screen.findByRole('table', { name: table })).getByText(name).closest('tr')!;

describe('the screen of a tracker (D282)', () => {
  it('is for those who set trackers up, and asks the platform nothing for the others', async () => {
    const calls = mockFetch({ loggedIn: true, role: 'viewer', trackerScreen: { screen: screenOf() } });
    renderApp('/ticketing/jira');
    expect(await screen.findByText('Only an administrator sets up a tracker')).toBeInTheDocument();
    expect(sent(calls, 'screen')).toHaveLength(0);
  });

  it('says that a container brought no screen', async () => {
    open({ screen: { name: 'jira', supported: false, preview: false, kinds: [], pages: [] } });
    expect(await screen.findByText('This tracker has no screen')).toBeInTheDocument();
    expect(screen.queryByRole('tablist')).toBeNull();
  });

  it('says why the screen could not be loaded', async () => {
    open({ screen: screenOf(), fail: 'screen' });
    expect(await screen.findByText('The screen of jira could not be loaded')).toBeInTheDocument();
    expect(screen.getByText(/the tracker did not answer \(screen\)/)).toBeInTheDocument();
  });

  it('shows the trouble of this tracker, and of no other', async () => {
    const state = (connector: string) => ({ connector, active: true, band: 'critical', health: { state: 'paused' as const, message: `401 at ${connector}` }, held: 0, before: 0 });
    open({ screen: screenOf(people()) }, undefined, { trackerStates: [state('jira'), state('github')] });
    expect(await screen.findByText('401 at jira')).toBeInTheDocument();
    expect(screen.queryByText('401 at github')).toBeNull();
    expect(screen.queryByText(/^It works/)).toBeNull();
  });

  it('says for each person what happens with their tickets', async () => {
    open({
      screen: screenOf(people(
        { source: 'omar@acme.example', open: 12 }, { source: 'sam@acme.example', open: 9 }, { source: 'noor@acme.example', open: 1 }, { source: 'bot@acme.example', open: 1 }, { source: 'gone@acme.example', open: 1 },
        { source: 'lina@acme.example', open: 4, mapping: mapped('person', 'lina@acme.example') },
        { source: 'fixed@acme.example', open: 2, mapping: mapped('person', 'fixed@acme.example', { origin: 'resource', target: 'acc-7', target_name: undefined, by: undefined, at: undefined }) },
        { source: 'none@acme.example', open: 2, mapping: mapped('person', 'none@acme.example', { target: '', target_name: undefined }) },
      )),
      suggestions: {
        'omar@acme.example': { choices: [choice('1', 'Omar A.', true)] },
        'sam@acme.example': { choices: [choice('2', 'Sam R.'), choice('3', 'Sam T.')] },
        'noor@acme.example': { choices: [choice('4', 'Noor H.')] },
        'gone@acme.example': { error: 'the search took too long' },
      },
    });
    await screen.findByText('Omar A.');
    for (const [who, what] of [
      ['omar', 'Omar A.'], ['omar', 'Found by its address, and used'], ['omar', '12 open findings'], ['sam', 'Not chosen'], ['sam', '2 accounts match, so none is used'],
      ['noor', 'Noor H. may be the one, but that is not certain'], ['bot', 'No account was found'], ['bot', '1 open finding'], ['gone', 'the search took too long'],
      ['lina', 'Chosen one'], ['lina', 'Chosen by sara@acme.example, Dec 30, 2026'], ['fixed', 'acc-7'], ['fixed', 'Named by the resource, and changed there'], ['none', 'Nobody'],
    ] as const) expect(within(await row(`${who}@acme.example`)).getByText(what)).toBeInTheDocument();
    expect(within(await row('fixed@acme.example')).queryByRole('button')).toBeNull(); // the resource counts, so nothing here could change it
    expect(within(await row('omar@acme.example')).queryByRole('button', { name: /^Use / })).toBeNull(); // it is used already
    expect(screen.getByText('When nothing is chosen: The ticket has no assignee.')).toBeInTheDocument();
  });

  it('asks only about those that nobody decided', async () => {
    const { calls } = open({ screen: screenOf(people({ source: 'a@acme.example', open: 1 }, { source: 'b@acme.example', open: 1, mapping: mapped('person', 'b@acme.example') })) });
    await screen.findByText('No account was found');
    expect(sent(calls, 'suggestions')).toEqual([{ kind: 'person', values: ['a@acme.example'] }]);
  });

  it('chooses one of several accounts, and does not ask again about the others', async () => {
    const { calls } = open({
      screen: screenOf(people({ source: 'sam@acme.example', open: 9 }, { source: 'omar@acme.example', open: 1 })),
      suggestions: { 'sam@acme.example': { choices: [choice('2', 'Sam R.'), choice('3', 'Sam T.', false, 'sam.t')] } },
    });
    await screen.findByText('2 accounts match, so none is used');
    await userEvent.click(screen.getByRole('button', { name: 'Choose for sam@acme.example' }));
    const dialog = await screen.findByRole('dialog', { name: 'Assignee for sam@acme.example' });
    await userEvent.click(within(dialog).getByRole('button', { name: /^Sam T\./ }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(await screen.findByText('Sam T.')).toBeInTheDocument();
    expect(sent(calls, 'mappings')).toEqual([{ kind: 'person', source: 'sam@acme.example', target: '3', target_name: 'Sam T.' }]);
    expect(sent(calls, 'suggestions')).toHaveLength(1);
  });

  it('searches the platform for a person', async () => {
    const { calls } = open({
      screen: screenOf(people({ source: 'bot@acme.example', open: 1 })),
      choices: (s) => (s === 'li' ? { choices: [choice('9', 'Lina K.')], more: true } : { choices: [], more: false }),
    });
    await screen.findByText('No account was found');
    await userEvent.click(screen.getByRole('button', { name: 'Choose for bot@acme.example' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText('Type a name or an address.')).toBeInTheDocument();
    expect(calls.some((c) => c.url.includes('/lookup'))).toBe(false); // nobody reads a list of the whole company
    await userEvent.type(within(dialog).getByRole('searchbox'), 'li');
    expect(await within(dialog).findByText('There are more. Type a part of the name.')).toBeInTheDocument();
    await userEvent.type(within(dialog).getByRole('searchbox'), 'xx');
    expect(await within(dialog).findByText('Nothing was found.')).toBeInTheDocument();
  });

  it('gives the tickets of a person to nobody, and takes a choice back', async () => {
    const { calls } = open({ screen: screenOf(people({ source: 'bot@acme.example', open: 1 })) });
    await screen.findByText('No account was found');
    await userEvent.click(screen.getByRole('button', { name: 'Choose for bot@acme.example' }));
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Give it to nobody' }));
    expect(await screen.findByText('Nobody')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Clear the choice for bot@acme.example' }));
    expect(await screen.findByText('No account was found')).toBeInTheDocument();
    expect(sent(calls, 'mappings').map((m) => m.target)).toEqual(['', null]);
  });

  it('keeps the dialog and says why a choice was not saved', async () => {
    open({ screen: screenOf(people({ source: 'sam@acme.example', open: 1 })), suggestions: { 'sam@acme.example': { choices: [choice('2', 'Sam R.')] } }, fail: 'mappings' });
    await screen.findByText(/^Sam R\. may be the one/);
    await userEvent.click(screen.getByRole('button', { name: 'Choose for sam@acme.example' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Sam R.' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('the tracker did not answer (mappings)');
  });

  it('only suggests what is not a person, and takes it with one press', async () => {
    const { calls } = open({
      screen: screenOf(people(), severities({ source: 'high', open: 3 }, { source: 'low', open: 1 })),
      suggestions: { high: { choices: [choice('1', 'Highest'), choice('2', 'High', true)] }, low: { choices: [choice('1', 'Highest')] } },
    }, '/ticketing/jira?kind=severity');
    expect(await screen.findByText('Suggested, not used yet')).toBeInTheDocument();
    expect(within(await row('Low', 'Severities')).getByText('Not chosen')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Use High for High' }));
    expect(await screen.findByText(/^Chosen by admin@example\.com/)).toBeInTheDocument();
    expect(sent(calls, 'mappings')).toEqual([{ kind: 'severity', source: 'high', target: '2', target_name: 'High' }]);
  });

  it('goes from one kind to the other, and says when there is nothing to map', async () => {
    const { history } = open({ screen: screenOf(people(), severities({ source: 'high', open: 3, mapping: mapped('severity', 'high') })) });
    expect(await screen.findByText('No open finding has an owner yet.')).toBeInTheDocument();
    await userEvent.click(within(screen.getByRole('navigation', { name: 'What is mapped' })).getByRole('link', { name: /Severities.*1 chosen/ }));
    expect(await screen.findByRole('table', { name: 'Severities' })).toBeInTheDocument();
    expect(history.location.search).toContain('kind=severity');
  });

  it('asks about 25 people at a time', async () => {
    const { calls } = open({ screen: screenOf({ ...people(...Array.from({ length: 30 }, (_, i) => ({ source: `p${i}@acme.example`, open: 1 }))), more: true }) });
    await row('p24@acme.example');
    expect(screen.queryByText('p25@acme.example')).toBeNull();
    await userEvent.click(screen.getByRole('button', { name: 'Show 5 more' }));
    expect(await screen.findByText('p29@acme.example')).toBeInTheDocument();
    expect(screen.getByText('The 30 with the most open findings are shown.')).toBeInTheDocument();
    await waitFor(() => expect(sent(calls, 'suggestions').map((b) => (b.values as string[]).length)).toEqual([25, 5]));
  });

  it('says on every row that the platform could not be asked', async () => {
    open({ screen: screenOf(people({ source: 'a@acme.example', open: 1 })), fail: 'suggestions' });
    expect(await screen.findByText('the tracker did not answer (suggestions)')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Choose for a@acme.example' })).toBeEnabled();
  });

  it('has no accessibility faults', async () => {
    const { container } = open({ screen: screenOf(people({ source: 'sam@acme.example', open: 9 })), suggestions: { 'sam@acme.example': { choices: [choice('2', 'Sam R.'), choice('3', 'Sam T.')] } } });
    await screen.findByText('2 accounts match, so none is used');
    expect(await axe(container)).toHaveNoViolations();
    await userEvent.click(screen.getByRole('button', { name: 'Choose for sam@acme.example' }));
    expect(await axe(await screen.findByRole('dialog'))).toHaveNoViolations();
  });
});

describe('trying a tracker out (D282)', () => {
  const finding = { finding: { id: 'f-1', title: 'SQL injection in search', severity: 'critical' } as Finding };
  const base: Setup = {
    screen: screenOf(people()),
    preview: { title: 'SQL injection in search', body: 'Severity: critical', fields: [{ name: 'Project', value: 'PAY', because: 'team payments' }, { name: 'Type', value: 'Bug' }], notes: ['The label field is not on the screen of this project.'] },
    testTicket: { ref: 'SEC-9', url: 'https://jira.example/browse/SEC-9', closed: true },
  };
  const tryOut = (more: Partial<Setup> = {}) => open({ ...base, ...more }, '/ticketing/jira?tab=try', { findings: [finding] });

  it('shows the ticket and why each field is what it is', async () => {
    const { calls, container } = tryOut();
    const ticket = await screen.findByRole('region', { name: 'The ticket it would get' });
    expect(await within(ticket).findByText('(team payments)')).toBeInTheDocument();
    expect(within(ticket).getByText('The label field is not on the screen of this project.')).toBeInTheDocument();
    expect(sent(calls, 'preview')).toEqual([{ finding_id: 'f-1' }]);
    expect(sent(calls, 'test-ticket')).toHaveLength(0); // looking opens nothing
    expect(await axe(container)).toHaveNoViolations();
  });

  it.each([
    [base.testTicket!, 'SEC-9 was opened and closed again. It works.'],
    [{ ref: 'SEC-9', closed: false, close_error: 'no such transition' }, 'SEC-9 was opened, but could not be closed. Close it by hand.'],
  ])('sends a test ticket and says what became of it', async (testTicket, text) => {
    const { calls } = tryOut({ testTicket });
    await userEvent.click(await screen.findByRole('button', { name: 'Send a test ticket' }));
    expect(await screen.findByText(text)).toBeInTheDocument();
    if (testTicket.url) expect(screen.getByRole('link', { name: 'Look at SEC-9' })).toHaveAttribute('href', testTicket.url);
    else expect(screen.getByText('no such transition')).toBeInTheDocument();
    expect(sent(calls, 'test-ticket')).toEqual([{ finding_id: 'f-1' }]);
  });

  it('says why a test ticket could not be opened', async () => {
    tryOut({ fail: 'test-ticket' });
    await userEvent.click(await screen.findByRole('button', { name: 'Send a test ticket' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('the tracker did not answer (test-ticket)');
  });

  it('still sends a test ticket where the platform cannot show one first', async () => {
    const { calls } = tryOut({ screen: { ...screenOf(people()), preview: false } });
    expect(await screen.findByText('This tracker cannot show a ticket before it is opened.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Send a test ticket' })).toBeEnabled();
    expect(sent(calls, 'preview')).toHaveLength(0);
  });

  it('draws the ticket again after a choice', async () => {
    const { calls } = open({ ...base, screen: screenOf(severities({ source: 'high', open: 1, mapping: mapped('severity', 'high') })) }, '/ticketing/jira?tab=try', { findings: [finding] });
    await screen.findByText('(team payments)');
    await userEvent.click(screen.getByRole('tab', { name: 'Mapping' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Clear the choice for High' }));
    await screen.findByText('Not chosen');
    await userEvent.click(screen.getByRole('tab', { name: 'Try it' }));
    await waitFor(() => expect(sent(calls, 'preview')).toHaveLength(2));
  });
});

describe('a page that a container adds (D282)', () => {
  const base = screenOf(people());
  const withPages: TrackerScreen = { ...base, pages: [{ id: 'sprints', title: 'Sprints', help: 'What runs now.' }] };
  const field = (name: string, kind: ActionField['kind'], more: Partial<ActionField> = {}): ActionField => ({ name, title: name[0]!.toUpperCase() + name.slice(1), kind, required: false, ...more });
  const action = (id: string, title: string, more: Partial<PageAction> = {}): PageAction => ({ id, title, on_row: false, fields: [], ...more });
  const page = (more: Partial<PageContent> = {}): PageContent => ({
    blocks: [
      { title: 'Board', text: 'one\ntwo', facts: [{ name: 'Owner', value: 'Ann', because: 'the board' }] },
      { table: { columns: ['Sprint', 'State'], more: false, rows: [
        { id: '7', cells: [{ text: 'Sprint 7', link: 'https://jira.example/7' }, { text: 'Late', tone: 'bad' }], actions: ['end'] },
        { id: '8', cells: [{ text: 'Sprint 8' }, { text: 'Fine', tone: 'good' }] },
      ] } },
    ],
    actions: [], ...more,
  });
  const show = (more: Partial<Setup> = {}) => open({ screen: withPages, page: page(), ...more }, '/ticketing/jira?page=sprints');
  const pressed = (calls: ReturnType<typeof mockFetch>) => calls.filter((c) => c.url.includes('/actions/')).map((c) => [c.url.split('/pages/')[1], JSON.parse(String(c.body)) as unknown]);

  it('is a tab beside those of Rampart, and shows what the container sent', async () => {
    const { container, history } = open({ screen: withPages, page: page() });
    await userEvent.click(await screen.findByRole('tab', { name: 'Sprints' }));
    const table = await screen.findByRole('table', { name: 'Sprints' });
    expect(history.location.search).toContain('page=sprints');
    expect(screen.getByText('What runs now.')).toBeInTheDocument();
    expect(screen.getByText('(the board)')).toBeInTheDocument();
    expect(within(table).getByRole('link', { name: 'Sprint 7' })).toHaveAttribute('href', 'https://jira.example/7');
    expect(within(table).getByText('Late')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('falls back to the mapping when the container has no such page', async () => {
    open({ screen: base }, '/ticketing/jira?page=sprints');
    expect(await screen.findByRole('tab', { name: 'Mapping', selected: true })).toBeInTheDocument();
  });

  it('says why a page could not be loaded, and what an empty table means', async () => {
    show({ fail: 'page' });
    expect(await screen.findByText('Sprints could not be loaded')).toBeInTheDocument();
    cleanup();
    show({ page: { actions: [], blocks: [{ table: { columns: ['A'], rows: [], empty: 'No sprint runs.', more: false } }] } });
    expect(await screen.findByText('No sprint runs.')).toBeInTheDocument();
  });

  it('does an action without questions at once, and reads the page again', async () => {
    const { calls } = show({ page: page({ actions: [action('sync', 'Read again')] }), acted: { message: 'Two sprints were read.', link: 'https://jira.example/board' } });
    await userEvent.click(await screen.findByRole('button', { name: 'Read again' }));
    expect(await screen.findByText('Two sprints were read.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Look at it' })).toHaveAttribute('href', 'https://jira.example/board');
    expect(pressed(calls)).toEqual([['sprints/actions/sync', { values: {} }]]);
    await waitFor(() => expect(calls.filter((c) => c.url.endsWith('/pages/sprints'))).toHaveLength(2));
  });

  it('puts the button of a row on the rows that have it, and asks first', async () => {
    const { calls } = show({ page: page({ actions: [action('end', 'End', { on_row: true, confirm: 'Its tickets go to the next one.' })] }) });
    const table = await screen.findByRole('table', { name: 'Sprints' });
    expect(within(table).getAllByRole('button')).toHaveLength(1);
    await userEvent.click(within(table).getByRole('button', { name: 'End: Sprint 7' }));
    const dialog = await screen.findByRole('dialog', { name: 'End: Sprint 7' });
    expect(within(dialog).getByText('Its tickets go to the next one.')).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(pressed(calls)).toHaveLength(0);
    await userEvent.click(within(table).getByRole('button', { name: 'End: Sprint 7' }));
    await userEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'End' }));
    expect(await screen.findByText('It is done.')).toBeInTheDocument();
    expect(pressed(calls)).toEqual([['sprints/actions/end', { row: '7', values: {} }]]);
  });

  it('draws every kind of field, and sends what was filled in', async () => {
    const { calls } = show({
      page: page({ actions: [action('plan', 'Plan', { fields: [
        field('ticket', 'text', { required: true, help: 'Its key.' }), field('note', 'long_text'), field('points', 'number', { value: '3' }), field('urgent', 'yes_no'),
        field('size', 'choice', { choices: [choice('s', 'Small'), choice('l', 'Large', false, 'two weeks')] }), field('person', 'lookup', { required: true, lookup: 'person' }),
      ] })] }),
      choices: (s) => ({ choices: s === 'li' ? [choice('9', 'Lina K.')] : [], more: false }),
    });
    await userEvent.click(await screen.findByRole('button', { name: 'Plan' }));
    const dialog = within(await screen.findByRole('dialog', { name: 'Plan' }));
    expect(await axe(screen.getByRole('dialog'))).toHaveNoViolations();
    const send = dialog.getByRole('button', { name: 'Plan' });
    await userEvent.type(dialog.getByRole('textbox', { name: 'Ticket' }), 'SEC-1');
    expect(send).toBeDisabled(); // nobody is chosen yet
    await userEvent.type(dialog.getByRole('textbox', { name: /^Note/ }), 'soon');
    await userEvent.click(dialog.getByRole('checkbox', { name: 'Urgent' }));
    await userEvent.selectOptions(dialog.getByRole('combobox', { name: /^Size/ }), 'Large (two weeks)');
    await userEvent.type(dialog.getByRole('searchbox', { name: 'Person' }), 'li');
    await userEvent.click(await dialog.findByRole('button', { name: 'Lina K.' }));
    await userEvent.click(send);
    await screen.findByText('It is done.');
    expect(pressed(calls)).toEqual([['sprints/actions/plan', { values: { ticket: 'SEC-1', note: 'soon', points: '3', urgent: 'true', size: 'l', person: '9' } }]]);
    expect(calls.find((c) => c.url.includes('/lookup'))?.url).toContain('kind=person');
  });

  it('keeps the form and says why it was not done', async () => {
    show({ page: page({ actions: [action('plan', 'Plan', { fields: [field('note', 'text')] }), action('sync', 'Read again')] }), fail: 'action' });
    await userEvent.click(await screen.findByRole('button', { name: 'Plan' }));
    const dialog = within(await screen.findByRole('dialog'));
    await userEvent.type(dialog.getByRole('textbox'), 'x');
    await userEvent.click(dialog.getByRole('button', { name: 'Plan' }));
    expect(await dialog.findByRole('alert')).toHaveTextContent('the tracker did not answer (action)');
    expect(dialog.getByRole('textbox')).toHaveValue('x');
    await userEvent.click(dialog.getByRole('button', { name: 'Cancel' }));
    await userEvent.click(screen.getByRole('button', { name: 'Read again' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('the tracker did not answer (action)');
  });
});
