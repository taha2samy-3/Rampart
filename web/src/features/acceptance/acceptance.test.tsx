import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { acceptance, app, finding, findingGroup, heldClose, mockFetch, renderApp, run } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

async function openInspector(sc: Parameters<typeof mockFetch>[0]) {
  const calls = mockFetch({ loggedIn: true, findings: [finding(1)], ...sc });
  renderApp('/findings?sel=f-1');
  const insp = await screen.findByRole('complementary', { name: 'Finding details' });
  await within(insp).findByRole('heading', { name: 'Finding 1' });
  return { calls, insp };
}
const post = (calls: ReturnType<typeof mockFetch>) => calls.find((c) => c.method === 'POST' && c.url === '/api/v1/risk-acceptances');

describe('requesting a risk acceptance', () => {
  it('a viewer is not offered it', async () => {
    const { insp } = await openInspector({ role: 'viewer' });
    expect(within(insp).queryByRole('button', { name: 'Request risk acceptance' })).toBeNull();
  });

  it('asks for a reason and an end date, caps the date by the tenant maximum, and sends the request', async () => {
    const { calls, insp } = await openInspector({});
    await userEvent.click(within(insp).getByRole('button', { name: 'Request risk acceptance' }));
    const dialog = await screen.findByRole('dialog', { name: 'Request risk acceptance' });
    const until = within(dialog).getByLabelText('Accepted until') as HTMLInputElement;
    expect(until.max).toMatch(/^\d{4}-\d\d-\d\d$/);
    const days = (Date.parse(until.max) - Date.now()) / 86_400_000;
    await waitFor(() => expect(Math.round(days)).toBeLessThanOrEqual(91)); // the tenant maximum is 90
    expect(within(dialog).getByText('At most 90 days from today. An acceptance has to end.')).toBeInTheDocument();

    const submit = within(dialog).getByRole('button', { name: 'Request acceptance' });
    expect(submit).toBeDisabled(); // no reason yet
    await userEvent.type(within(dialog).getByLabelText('Why is this risk acceptable?'), 'internal service, behind the VPN');
    await userEvent.selectOptions(within(dialog).getByRole('combobox', { name: 'When it ends' }), 'notify_only');
    await userEvent.click(submit);
    await waitFor(() => expect(post(calls)).toBeDefined());
    const body = JSON.parse(post(calls)!.body!);
    expect(body).toMatchObject({ findingIds: ['f-1'], justification: 'internal service, behind the VPN', onExpiry: 'notify_only' });
    expect(new Date(body.expiresAt).getTime()).toBeGreaterThan(Date.now());
    expect(post(calls)!.headers['X-CSRF-Token']).toBe('csrf-1');
    expect(await screen.findByRole('status')).toHaveTextContent('Risk accepted'); // the confirmation toast
  });

  it('says the request waits when the tenant needs approval', async () => {
    const { insp } = await openInspector({ accept: 'pending' });
    await userEvent.click(within(insp).getByRole('button', { name: 'Request risk acceptance' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.type(within(dialog).getByLabelText('Why is this risk acceptable?'), 'because');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Request acceptance' }));
    expect(await screen.findByText('Request sent for approval')).toBeInTheDocument();
  });

  it('shows the server reason when it is refused, and keeps what was typed', async () => {
    const { insp } = await openInspector({ accept: 400 });
    await userEvent.click(within(insp).getByRole('button', { name: 'Request risk acceptance' }));
    const dialog = await screen.findByRole('dialog');
    await userEvent.type(within(dialog).getByLabelText('Why is this risk acceptable?'), 'my reasoning');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Request acceptance' }));
    expect(await within(dialog).findByText('The request was not sent')).toBeInTheDocument();
    expect(within(dialog).getByText(/at most 90 days/)).toBeInTheDocument();
    expect(within(dialog).getByLabelText('Why is this risk acceptable?')).toHaveValue('my reasoning');
  });

  it('"e" opens it, but only for a finding that can still be accepted', async () => {
    await openInspector({});
    await userEvent.keyboard('e');
    expect(await screen.findByRole('dialog', { name: 'Request risk acceptance' })).toBeInTheDocument();
  });

  it('a fixed finding has nothing to accept', async () => {
    const fixed = finding(1);
    fixed.finding.state = 'fixed';
    const { insp } = await openInspector({ findings: [fixed] });
    expect(within(insp).queryByRole('button', { name: 'Request risk acceptance' })).toBeNull();
    await userEvent.keyboard('e');
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('while a finding is accepted, the inspector says until when and who owns it', async () => {
    const accepted = finding(1);
    accepted.finding.state = 'risk_accepted';
    (accepted.finding as Record<string, unknown>).risk_acceptance_id = 'acc-1';
    const { insp } = await openInspector({ findings: [accepted], acceptances: [acceptance(1, { status: 'approved', owner: 'user:omar@acme.example' })] });
    expect(await within(insp).findByText(/Risk accepted until/)).toBeInTheDocument();
    expect(within(insp).getByText(/Owner: omar@acme.example/)).toBeInTheDocument();
  });

  it('names the connection when a ticket asked for it, and gives the reason once', async () => {
    const accepted = finding(1);
    Object.assign(accepted.finding, { state: 'risk_accepted', risk_acceptance_id: 'acc-1', state_reason: 'risk acceptance 01a2cc49-183a-716a-b108-793805454c8e: Ticket SEC-1 was closed by Robin.' });
    const { insp } = await openInspector({ findings: [accepted], acceptances: [acceptance(1, { status: 'approved', owner: 'tracker:jira-dc', justification: 'Ticket SEC-1 was closed by Robin.' })] });
    expect(await within(insp).findByText(/Owner: Ticketing \(jira-dc\)\. Ticket SEC-1 was closed by Robin\./)).toBeInTheDocument();
    expect(within(insp).queryByText(/01a2cc49/)).toBeNull();
  });

  it('the dialog has no accessibility violations', async () => {
    const { insp } = await openInspector({});
    await userEvent.click(within(insp).getByRole('button', { name: 'Request risk acceptance' }));
    expect(await axe(await screen.findByRole('dialog'))).toHaveNoViolations();
  });
});

describe('the workflow page', () => {
  const pending = acceptance(1, { requester: 'user:sara@acme.example', owner: 'user:sara@acme.example' });
  const approved = acceptance(2, { status: 'approved', approver: 'user:boss@acme.example' });
  const theirs = acceptance(3, { requester: 'user:omar@acme.example', owner: 'user:omar@acme.example' });

  it('lists acceptances, filters by status, and shows who asked and why', async () => {
    const calls = mockFetch({ loggedIn: true, role: 'admin', acceptances: [pending, approved, theirs] });
    const { container } = renderApp('/workflow');
    const grid = await screen.findByRole('grid', { name: 'Risk acceptances' });
    expect(within(grid).getAllByRole('row').filter((r) => r.hasAttribute('data-row-id'))).toHaveLength(3);
    expect(await axe(container)).toHaveNoViolations();
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Show' }), 'approved');
    await waitFor(() => expect(calls.some((c) => c.url.includes('status=approved'))).toBe(true));
    await waitFor(() => expect(within(screen.getByRole('grid', { name: 'Risk acceptances' })).getAllByRole('row').filter((r) => r.hasAttribute('data-row-id'))).toHaveLength(1));
  });

  it('an admin approves a request somebody else made', async () => {
    const calls = mockFetch({ loggedIn: true, role: 'admin', acceptances: [theirs] });
    renderApp('/workflow?sel=acc-3');
    const detail = await screen.findByRole('complementary', { name: 'Risk acceptance details' });
    await userEvent.click(await within(detail).findByRole('button', { name: 'Approve' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'POST' && c.url === '/api/v1/risk-acceptances/acc-3/approve')).toBe(true));
    expect(await screen.findByText('Risk accepted')).toBeInTheDocument();
  });

  it('you cannot approve your own request, and are told why', async () => {
    mockFetch({ loggedIn: true, role: 'admin', acceptances: [acceptance(1, { requester: 'user:sara@acme.example' })] });
    renderApp('/workflow?sel=acc-1');
    const detail = await screen.findByRole('complementary', { name: 'Risk acceptance details' });
    expect(await within(detail).findByText('You asked for this, so someone else has to approve it.')).toBeInTheDocument();
    expect(within(detail).queryByRole('button', { name: 'Approve' })).toBeNull();
    expect(within(detail).getByRole('button', { name: 'Withdraw' })).toBeInTheDocument();
  });

  it('lists the proof as downloads, and lets the person who asked attach a file (D60)', async () => {
    const proof = { id: 'p-1', name: 'CISO approval.pdf', content_type: 'application/pdf', size_bytes: 52_000, uploaded_by: 'user:sara@acme.example', uploaded_at: '2026-11-11T09:00:00Z' };
    const calls = mockFetch({ loggedIn: true, role: 'triager', acceptances: [pending], proofs: [proof] });
    renderApp('/workflow?sel=acc-1');
    const detail = await screen.findByRole('complementary', { name: 'Risk acceptance details' });
    const link = await within(detail).findByRole('link', { name: 'CISO approval.pdf' });
    expect(link).toHaveAttribute('href', '/api/v1/risk-acceptances/acc-1/proofs/p-1');
    expect(within(detail).getByText(/51 KB, attached by sara@acme.example/)).toBeInTheDocument();
    expect(await axe(detail)).toHaveNoViolations();
    await userEvent.upload(within(detail).getByLabelText('Attach a file'), new File(['%PDF-1.7'], 'minutes.pdf', { type: 'application/pdf' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'POST' && c.url === '/api/v1/risk-acceptances/acc-1/proofs')).toBe(true));
    expect(await screen.findByText('File attached')).toBeInTheDocument();
  });

  it('says why a file was refused, and offers no upload to someone unrelated', async () => {
    mockFetch({ loggedIn: true, role: 'triager', acceptances: [pending], proofUpload: 422 });
    renderApp('/workflow?sel=acc-1');
    const detail = await screen.findByRole('complementary', { name: 'Risk acceptance details' });
    expect(await within(detail).findByText('No proof is attached.')).toBeInTheDocument();
    await userEvent.upload(within(detail).getByLabelText('Attach a file'), new File(['PK'], 'minutes.docx'), { applyAccept: false });
    expect(await within(detail).findByText(/.docx files are not accepted/)).toBeInTheDocument();
  });

  it('a triager who did not ask cannot attach proof', async () => {
    mockFetch({ loggedIn: true, role: 'triager', acceptances: [theirs] });
    renderApp('/workflow?sel=acc-3');
    const detail = await screen.findByRole('complementary', { name: 'Risk acceptance details' });
    await within(detail).findByText('No proof is attached.');
    expect(within(detail).queryByLabelText('Attach a file')).toBeNull();
  });

  it('a triager cannot approve or reject', async () => {
    mockFetch({ loggedIn: true, role: 'triager', acceptances: [theirs] });
    renderApp('/workflow?sel=acc-3');
    const detail = await screen.findByRole('complementary', { name: 'Risk acceptance details' });
    await within(detail).findAllByRole('heading');
    expect(within(detail).queryByRole('button', { name: 'Approve' })).toBeNull();
    expect(within(detail).queryByRole('button', { name: 'Reject' })).toBeNull();
    expect(within(detail).queryByRole('button', { name: 'Revoke' })).toBeNull(); // not theirs
  });

  it('rejecting needs a reason', async () => {
    const calls = mockFetch({ loggedIn: true, role: 'admin', acceptances: [theirs] });
    renderApp('/workflow?sel=acc-3');
    const detail = await screen.findByRole('complementary', { name: 'Risk acceptance details' });
    await userEvent.click(await within(detail).findByRole('button', { name: 'Reject' }));
    const confirm = within(detail).getByRole('button', { name: 'Reject request' });
    expect(confirm).toBeDisabled();
    await userEvent.type(within(detail).getByLabelText('Reason'), 'the VPN claim is wrong');
    await userEvent.click(confirm);
    await waitFor(() => expect(calls.find((c) => c.url.endsWith('/reject'))).toBeDefined());
    expect(JSON.parse(calls.find((c) => c.url.endsWith('/reject'))!.body!)).toEqual({ note: 'the VPN claim is wrong' });
  });

  it('the owner can revoke an approved acceptance', async () => {
    const mine = acceptance(2, { status: 'approved', owner: 'user:sara@acme.example', requester: 'user:omar@acme.example' });
    const calls = mockFetch({ loggedIn: true, role: 'triager', acceptances: [mine] });
    renderApp('/workflow?sel=acc-2');
    const detail = await screen.findByRole('complementary', { name: 'Risk acceptance details' });
    await userEvent.click(await within(detail).findByRole('button', { name: 'Revoke' }));
    await userEvent.click(within(detail).getByRole('button', { name: 'Revoke acceptance' }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/revoke'))).toBe(true));
  });

  it('a refused decision says why', async () => {
    mockFetch({ loggedIn: true, role: 'admin', decide: 400, acceptances: [theirs] });
    renderApp('/workflow?sel=acc-3');
    const detail = await screen.findByRole('complementary', { name: 'Risk acceptance details' });
    await userEvent.click(await within(detail).findByRole('button', { name: 'Approve' }));
    expect(await within(detail).findByText('The decision was not saved')).toBeInTheDocument();
    expect(within(detail).getByText(/cannot approve their own/)).toBeInTheDocument();
  });

  it('an empty page says how to start', async () => {
    mockFetch({ loggedIn: true, acceptances: [] });
    renderApp('/workflow');
    expect(await screen.findByText('No risk acceptances')).toBeInTheDocument();
  });
});

describe('held mass-closes on workflow page', () => {
  it('switches to held closes tab and displays held closes with confirm and discard buttons for maintainers', async () => {
    const hc = heldClose(1, { id: 'hc-1', finding_ids: ['f-1', 'f-2', 'f-3'] });
    const calls = mockFetch({ loggedIn: true, role: 'maintainer', heldCloses: [hc], runs: [[run(1, { id: 'run-1-00000000', application_id: 'app-1' })]], findings: [finding(1), finding(2)] });
    renderApp('/workflow');

    // Switch to Held Closes tab
    const tabBtn = await screen.findByRole('button', { name: 'Held closes' });
    await userEvent.click(tabBtn);

    expect(await screen.findByRole('grid', { name: 'Held closes' })).toBeInTheDocument();
    expect(screen.getByText('3 to close')).toBeInTheDocument();

    // Select the row
    await userEvent.click(screen.getByText('3 to close'));

    // Drawer shows details and confirm/discard buttons
    const detail = await screen.findByRole('complementary', { name: 'Held close details' });
    expect(await within(detail).findByRole('button', { name: 'Close the findings' })).toBeInTheDocument();
    expect(within(detail).getByRole('button', { name: 'Keep them open' })).toBeInTheDocument();

    // Named as people know them; one that cannot be read keeps its id
    expect(await within(detail).findByRole('link', { name: 'Finding 2' })).toHaveAttribute('href', '/findings/f-2');
    expect(within(detail).getByRole('link', { name: 'f-3' })).toBeInTheDocument();

    // Confirm close
    await userEvent.click(within(detail).getByRole('button', { name: 'Close the findings' }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/confirm'))).toBe(true));
  });

  it('a viewer sees the held closes but cannot confirm or discard', async () => {
    const hc = heldClose(2, { id: 'hc-2' });
    mockFetch({ loggedIn: true, role: 'viewer', heldCloses: [hc], runs: [[run(2, { id: 'run-2-00000000', application_id: 'app-2' })]] });
    renderApp('/workflow?tab=held_closes&sel=hc-2');

    await screen.findByRole('grid', { name: 'Held closes' });
    const detail = await screen.findByRole('complementary', { name: 'Held close details' });
    expect(within(detail).queryByRole('button', { name: 'Close the findings' })).toBeNull();
    expect(await within(detail).findByText('Deciding needs the maintainer role on the application.')).toBeInTheDocument();
  });
});

describe('a held close that was decided', () => {
  it('says who decided what, and asks nothing more', async () => {
    mockFetch({ loggedIn: true, role: 'maintainer', heldCloses: [heldClose(1, { id: 'hc-1', finding_ids: ['a', 'b', 'c', 'd', 'e', 'f'], decision: 'discarded', decided_by: 'user:sara@acme.example', decided_at: '2026-11-14T10:00:00Z' })] });
    renderApp('/workflow?tab=held_closes&sel=hc-1');
    const detail = await screen.findByRole('complementary', { name: 'Held close details' });
    expect(await within(detail).findByText('Kept open. sara@acme.example, Nov 14, 2026.')).toBeInTheDocument();
    expect(within(detail).getByText('And 1 more.')).toBeInTheDocument();
    expect(within(detail).queryByRole('button', { name: 'Close the findings' })).toBeNull();
  });
});

describe('finding groups on workflow page', () => {
  it('lists finding groups and displays findings in inspector when selected', async () => {
    const grp = findingGroup(1, { id: 'grp-1', name: 'Log4j Remediation Squad', member_count: 2, application_id: 'app-1', progress: { open: 1, in_progress: 0, fixed: 1, dismissed: 0 } });
    mockFetch({ loggedIn: true, role: 'maintainer', apps: [app(1)], groups: [grp], findings: [finding(1), finding(2)], groupFindings: { 'grp-1': ['f-1', 'f-2'] } });
    const { container } = renderApp('/workflow?tab=groups');

    expect(await screen.findByRole('grid', { name: 'Finding groups table' })).toBeInTheDocument();
    expect(screen.getByText('Log4j Remediation Squad')).toBeInTheDocument();
    expect(screen.getByText('1 of 2 done')).toBeInTheDocument();

    // Select row
    await userEvent.click(screen.getByText('Log4j Remediation Squad'));
    const detail = await screen.findByRole('complementary', { name: 'Finding group details' });
    expect(within(detail).getByRole('heading', { name: 'Log4j Remediation Squad' })).toBeInTheDocument();
    expect(await within(detail).findByText('Finding 1')).toBeInTheDocument();
    expect(within(detail).getByText('Finding 2')).toBeInTheDocument();
    expect(within(detail).queryByText('f-1')).not.toBeInTheDocument(); // the id says nothing to a person
    expect(within(detail).getByRole('button', { name: 'Delete group' })).toBeInTheDocument();

    expect(await axe(container)).toHaveNoViolations();
  });

  it('creates a new finding group with name and description', async () => {
    const calls = mockFetch({ loggedIn: true, role: 'maintainer', apps: [app(1)], groups: [] });
    renderApp('/workflow?tab=groups');

    expect(await screen.findByText('No finding groups yet')).toBeInTheDocument();
    await userEvent.click(screen.getAllByRole('button', { name: 'New group' })[0]!);

    const dialog = await screen.findByRole('dialog', { name: 'New group' });
    await userEvent.type(within(dialog).getByLabelText('Name'), 'Sprint 42 Vulnerabilities');
    await userEvent.type(within(dialog).getByLabelText('Description'), 'Consolidated ticketing for sprint 42');

    await userEvent.click(within(dialog).getByRole('button', { name: 'Create group' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'POST' && c.url === '/api/v1/groups')).toBe(true));
    const createCall = calls.find((c) => c.method === 'POST' && c.url === '/api/v1/groups');
    expect(JSON.parse(createCall!.body!)).toMatchObject({
      name: 'Sprint 42 Vulnerabilities',
      description: 'Consolidated ticketing for sprint 42',
      application_id: 'app-1',
    });
  });

  // D90: a maintainer of the group's application opens one ticket for the whole group; a triager cannot.
  it('opens one ticket for a group, and shows its state', async () => {
    const grp = findingGroup(1, { id: 'grp-1', application_id: 'app-1' });
    const calls = mockFetch({ loggedIn: true, role: 'maintainer', apps: [app(1)], groups: [grp] });
    renderApp('/workflow?tab=groups&sel=grp-1');
    const detail = await screen.findByRole('complementary', { name: 'Finding group details' });
    expect(await within(detail).findByText(/No ticket/)).toBeInTheDocument();
    await userEvent.click(await within(detail).findByRole('button', { name: 'Open one ticket for the group' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'POST' && c.url === '/api/v1/groups/grp-1/ticket')).toBe(true));
  });

  it('a triager sees the ticket but cannot open it', async () => {
    const grp = findingGroup(1, { id: 'grp-1', application_id: 'app-1', ticket: { status: 'done', external_ref: 'SEC-12', url: 'https://jira.example/browse/SEC-12' } });
    mockFetch({ loggedIn: true, role: 'triager', apps: [app(1)], groups: [grp] });
    renderApp('/workflow?tab=groups&sel=grp-1');
    const detail = await screen.findByRole('complementary', { name: 'Finding group details' });
    expect(await within(detail).findByText(/Open as SEC-12/)).toBeInTheDocument();
    expect(within(detail).queryByRole('button', { name: /ticket/ })).toBeNull();
  });
});
