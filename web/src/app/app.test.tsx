import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { qk } from '@/api';
import { finding, mockFetch, renderApp } from '@/test/helpers';

vi.mock('@/lib/nav', () => ({ navigateTo: vi.fn() }));
import { navigateTo } from '@/lib/nav';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe('bootstrap sequence', () => {
  it('calls ui-config, then session, then permissions, in that order', async () => {
    const calls = mockFetch({ loggedIn: true, findings: [] });
    renderApp('/findings');
    await screen.findByText('No findings yet');
    const order = calls.map((c) => c.url.split('?')[0]).filter((u) => ['/api/v1/ui-config', '/auth/session', '/api/v1/me/permissions'].includes(u!));
    expect(order).toEqual(['/api/v1/ui-config', '/auth/session', '/api/v1/me/permissions']);
  });

  it('keeps the page while the permissions cannot be read again, and shows the problem when they never were', async () => {
    mockFetch({ loggedIn: true, findings: [] });
    const answer = globalThis.fetch;
    let down = false;
    vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      if (down && url.includes('/api/v1/me/permissions')) return Promise.resolve(new Response('{}', { status: 503 }));
      return answer(input, init);
    });
    const { client, unmount } = renderApp('/findings');
    await screen.findByText('No findings yet');
    down = true;
    await act(async () => {
      await client.refetchQueries({ queryKey: qk.permissions() });
      await new Promise((r) => setTimeout(r, 20)); // the screen hears of it in the next turn
    });
    expect(client.getQueryCache().findAll({ queryKey: qk.permissions() }).some((q) => q.state.status === 'error')).toBe(true);
    expect(screen.getByText('No findings yet')).toBeInTheDocument();
    unmount();

    renderApp('/findings');
    expect(await screen.findByRole('button', { name: /try again/i })).toBeInTheDocument();
    expect(screen.queryByText('No findings yet')).toBeNull();
  });

  it('401 on the session shows the login screen and remembers where you were', async () => {
    mockFetch({ loggedIn: false });
    const { history, container } = renderApp('/findings?q=risk:high');
    expect(await screen.findByRole('heading', { name: 'Sign in to Rampart' })).toBeInTheDocument();
    expect(screen.queryByText(/no-builtin/i)).toBeNull();
    expect(history.location.pathname).toBe('/login');
    expect(history.location.search).toContain('return_to=');
    expect(await axe(container)).toHaveNoViolations();
  });

  it('somebody who is signed in already goes on to the page of the server that connects an assistant', async () => {
    mockFetch({ loggedIn: true });
    const { history } = renderApp('/login?return_to=%2Foauth%2Fauthorize%3Fclient_id%3Dx');
    await waitFor(() => expect(navigateTo).toHaveBeenCalledWith('/oauth/authorize?client_id=x'));
    expect(history.location.pathname).toBe('/login');
  });

  it('a single identity provider skips the chooser and navigates to /auth/login', async () => {
    mockFetch({ loggedIn: false });
    renderApp('/login?return_to=%2Ffindings%3Fq%3Drisk%3Ahigh');
    await userEvent.click(await screen.findByRole('button', { name: 'Continue with Default SSO' }));
    expect(navigateTo).toHaveBeenCalledWith('/auth/login?return_to=%2Ffindings%3Fq%3Drisk%3Ahigh');
    expect(screen.queryByRole('radio')).toBeNull();
  });

  it('a SAML provider has a button, and its name goes with the request', async () => {
    mockFetch({ loggedIn: false, methods: [{ id: 'corp', name: 'Corp SAML', type: 'saml' }] });
    renderApp('/login');
    await userEvent.click(await screen.findByRole('button', { name: 'Continue with Corp SAML' }));
    expect(navigateTo).toHaveBeenCalledWith('/auth/login?return_to=%2Ffindings&idp=corp');
  });

  it('a tenant sign-in page offers the providers of that tenant, and the chosen one is used', async () => {
    const calls = mockFetch({
      loggedIn: false,
      tenantMethods: { acme: [{ id: 'default', name: 'Single sign-on', type: 'oidc' }, { id: 'okta', name: 'Acme Okta', type: 'oidc' }] },
    });
    renderApp('/t/acme/login');
    await userEvent.click(await screen.findByRole('radio', { name: 'Acme Okta' }));
    expect(calls.some((c) => c.url === '/api/v1/ui-config?tenant=acme')).toBe(true);
    await userEvent.click(screen.getByRole('button', { name: 'Continue' }));
    expect(navigateTo).toHaveBeenCalledWith('/auth/login?tenant=acme&return_to=%2Ffindings&idp=okta');
  });

  it('typing another tenant asks for its sign-in methods', async () => {
    mockFetch({ loggedIn: false, tenantMethods: { beta: [{ id: 'okta', name: 'Beta Okta', type: 'oidc' }] } });
    renderApp('/t/acme/login');
    const field = await screen.findByLabelText('Tenant');
    await userEvent.clear(field);
    await userEvent.type(field, 'beta');
    await userEvent.tab();
    expect(await screen.findByRole('button', { name: 'Continue with Beta Okta' })).toBeInTheDocument();
  });

  it.each([
    ['domain_not_allowed', /email domain may not sign in here/],
    ['domain_unverified', /not approved for this sign-in method/],
    ['group_required', /not in the group/],
    ['deactivated', /switched your account off/],
    ['acr_not_met', /stronger sign-in/],
    ['invalid_response', /could not trust the answer/],
    ['idp_not_found', /no longer exists/],
  ])('explains a refused sign-in: %s', async (code, text) => {
    mockFetch({ loggedIn: false });
    renderApp(`/login?error=${code}`);
    expect(await screen.findByText(text)).toBeInTheDocument();
  });

  it('an unsafe return_to is replaced, and the tenant field appears on /t/<tenant>/login', async () => {
    mockFetch({ loggedIn: false });
    renderApp('/t/acme/login?return_to=https%3A%2F%2Fevil.example');
    const tenant = await screen.findByLabelText('Tenant');
    expect(tenant).toHaveValue('acme');
    await userEvent.click(screen.getByRole('button', { name: 'Continue with Default SSO' }));
    expect(navigateTo).toHaveBeenCalledWith('/auth/login?tenant=acme&return_to=%2Ffindings');
  });

  it('maps backend error codes to plain copy and never shows the code', async () => {
    mockFetch({ loggedIn: false });
    const { container } = renderApp('/login?error=no_access&request_id=req_9');
    expect(await screen.findByText(/no access to this tenant/)).toBeInTheDocument();
    expect(screen.queryByText('no_access')).toBeNull();
    expect(screen.getByText('req_9')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });
});

describe('local administrator sign-in (break-glass)', () => {
  const PASSWORD = { id: 'local', name: 'Username and password', type: 'password' };
  const SSO = { id: 'default', name: 'Default SSO', type: 'oidc' };

  it('alone it is the primary action and posts JSON to /auth/local/login, then loads the app', async () => {
    const calls = mockFetch({ loggedIn: false, methods: [PASSWORD] });
    const { container } = renderApp('/login?return_to=%2Ffindings');
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText('Username'), 'admin');
    await user.type(screen.getByLabelText('Password'), 'correct-horse-9');
    expect(await axe(container)).toHaveNoViolations();
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    await waitFor(() => expect(navigateTo).toHaveBeenCalledWith('/findings'));
    const post = calls.find((c) => c.url === '/auth/local/login')!;
    expect(post.method).toBe('POST');
    expect(post.headers['Content-Type']).toBe('application/json');
    expect(JSON.parse(post.body!)).toEqual({ username: 'admin', password: 'correct-horse-9' });
    expect(screen.queryByRole('button', { name: /Continue with/ })).toBeNull();
  });

  it('next to single sign-on, SSO stays the one primary action and the form is secondary', async () => {
    mockFetch({ loggedIn: false, methods: [SSO, PASSWORD] });
    const { container } = renderApp('/login');
    const sso = await screen.findByRole('button', { name: 'Continue with Default SSO' });
    const local = screen.getByRole('button', { name: 'Sign in' });
    expect(sso.className).toContain('bg-accent');
    expect(local.className).not.toContain('bg-accent');
    expect(screen.getByText('Or sign in as the local administrator')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('a wrong password shows plain copy, clears the field, and never echoes the password', async () => {
    mockFetch({ loggedIn: false, methods: [PASSWORD], local: 401 });
    const { container } = renderApp('/login');
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText('Username'), 'admin');
    await user.type(screen.getByLabelText('Password'), 'wrong-password-1');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByText('Wrong username or password.')).toBeInTheDocument();
    expect(screen.getByText('Check them and try again.')).toBeInTheDocument();
    expect(screen.getByLabelText('Password')).toHaveValue('');
    expect(container.textContent).not.toContain('wrong-password-1');
    expect(navigateTo).not.toHaveBeenCalled();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('a locked account says so, with the wait and the way out', async () => {
    mockFetch({ loggedIn: false, methods: [PASSWORD], local: 429 });
    renderApp('/login');
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText('Username'), 'admin');
    await user.type(screen.getByLabelText('Password'), 'whatever-password');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByText('Too many attempts.')).toBeInTheDocument();
    expect(screen.getByText(/rampart admin set-password/)).toBeInTheDocument();
    expect(screen.getByText('req_local')).toBeInTheDocument();
  });

  it('on /t/<tenant>/login the tenant goes with the credentials', async () => {
    const calls = mockFetch({ loggedIn: false, methods: [PASSWORD] });
    renderApp('/t/acme/login');
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText('Username'), 'admin');
    await user.type(screen.getByLabelText('Password'), 'correct-horse-9');
    await user.click(screen.getByRole('button', { name: 'Sign in' }));
    await waitFor(() => expect(calls.some((c) => c.url === '/auth/local/login')).toBe(true));
    expect(JSON.parse(calls.find((c) => c.url === '/auth/local/login')!.body!).tenant).toBe('acme');
  });
});

describe('findings route', () => {
  it('empty workbench: shell, list and the upload command, and no details pane while nothing is picked', async () => {
    mockFetch({ loggedIn: true, findings: [] });
    const { container } = renderApp('/findings');
    expect(await screen.findByText('No findings yet')).toBeInTheDocument();
    expect(screen.getByText('rampart upload semgrep.sarif --parser sarif --source default')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Copy' })).toBeInTheDocument();
    expect(screen.getByRole('navigation', { name: 'Main' })).toBeInTheDocument();
    expect(screen.queryByRole('complementary', { name: 'Finding details' })).toBeNull();
    expect(screen.getByRole('textbox', { name: 'Filter findings' })).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('populated: rows with band, score, title, application, state, first seen; selecting fills the inspector', async () => {
    mockFetch({ loggedIn: true, findings: [finding(1, 'critical'), finding(2, 'high'), finding(3, 'low')] });
    const { container } = renderApp('/findings');
    const grid = await screen.findByRole('grid', { name: 'Findings' });
    await screen.findByText('Finding 1');
    const rows = within(grid).getAllByRole('row').filter((r) => r.hasAttribute('data-row-id'));
    expect(rows).toHaveLength(3);
    expect(within(rows[0]!).getByText('Finding 1')).toBeInTheDocument();
    expect(within(rows[0]!).getByText('700')).toBeInTheDocument();
    expect(within(rows[0]!).getByRole('img', { name: /^Score 700 of 1000/ })).toBeInTheDocument();
    expect(screen.getByText('3 findings')).toBeInTheDocument();
    expect(screen.queryByRole('complementary', { name: 'Finding details' })).toBeNull();
    await userEvent.click(rows[1]!);
    const insp = await screen.findByRole('complementary', { name: 'Finding details' });
    await waitFor(() => expect(within(insp).getByRole('heading', { name: 'Finding 2' })).toBeInTheDocument());
    expect(within(insp).getByText('Why this score')).toBeInTheDocument();
    expect(within(insp).getAllByText('Known exploited').length).toBeGreaterThan(0);
    expect(await axe(container)).toHaveNoViolations();
  });

  it('a paused deadline is not late, and a finding that came back says how often', async () => {
    const f = finding(1);
    Object.assign(f, { sla_due_date: '2026-01-01T00:00:00Z' });
    Object.assign(f.finding, { state: 'risk_accepted', sla_paused_at: '2025-12-20T00:00:00Z', reopened_count: 2 });
    const closed = finding(2);
    Object.assign(closed, { sla_due_date: '2026-01-01T00:00:00Z' });
    Object.assign(closed.finding, { state: 'fixed' });
    mockFetch({ loggedIn: true, findings: [f, closed] });
    renderApp('/findings?sel=f-1');
    const insp = await screen.findByRole('complementary', { name: 'Finding details' });
    expect(await within(insp).findByText('Risk accepted, high, deadline paused since Dec 20, 2025.')).toBeInTheDocument();
    expect(within(insp).getByText('Jan 1, 2026, paused since Dec 20, 2025')).toBeInTheDocument();
    expect(within(insp).getByText('2 times, after it was fixed')).toBeInTheDocument();
    const rows = screen.getAllByRole('row').filter((r) => r.dataset.rowId);
    expect(within(rows[0]!).getByText('Paused')).toBeInTheDocument();
    expect(rows[1]).not.toHaveTextContent(/late/); // fixed: no deadline left to miss
  });

  it('the details close with the button and with Escape, and the focus goes back to the row', async () => {
    mockFetch({ loggedIn: true, findings: [finding(1), finding(2)] });
    const { history } = renderApp('/findings');
    await screen.findByText('Finding 1');
    const row = () => screen.getAllByRole('row').find((r) => r.dataset.rowId === 'f-2')!;

    await userEvent.click(row());
    const insp = await screen.findByRole('complementary', { name: 'Finding details' });
    await userEvent.click(within(insp).getByRole('button', { name: 'Close the details' }));
    await waitFor(() => expect(screen.queryByRole('complementary', { name: 'Finding details' })).toBeNull());
    expect(history.location.search).not.toContain('sel=');
    expect(row()).toHaveFocus();

    await userEvent.click(row());
    await screen.findByRole('complementary', { name: 'Finding details' });
    // Escape in a field belongs to the field.
    screen.getByRole('textbox', { name: 'Filter findings' }).focus();
    await userEvent.keyboard('{Escape}');
    expect(screen.getByRole('complementary', { name: 'Finding details' })).toBeInTheDocument();
    row().focus();
    await userEvent.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('complementary', { name: 'Finding details' })).toBeNull());
  });

  it('Escape closes an open dialog and leaves the details behind it open', async () => {
    mockFetch({ loggedIn: true, findings: [finding(1)] });
    renderApp('/findings?sel=f-1');
    const insp = await screen.findByRole('complementary', { name: 'Finding details' });
    await userEvent.click(await within(insp).findByRole('button', { name: 'Change state' }));
    await screen.findByRole('dialog');
    await userEvent.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(screen.getByRole('complementary', { name: 'Finding details' })).toBeInTheDocument();
  });

  it('keyboard: j and k move the selection', async () => {
    mockFetch({ loggedIn: true, findings: [finding(1), finding(2), finding(3)] });
    const { history } = renderApp('/findings');
    await screen.findByText('Finding 1');
    const first = screen.getAllByRole('row').find((r) => r.hasAttribute('data-row-id'))!;
    first.focus();
    await userEvent.keyboard('j');
    await waitFor(() => expect(history.location.search).toContain('sel=f-1'));
    await userEvent.keyboard('j');
    await waitFor(() => expect(history.location.search).toContain('sel=f-2'));
    await userEvent.keyboard('k');
    await waitFor(() => expect(history.location.search).toContain('sel=f-1'));
  });

  it('typing in the query bar writes q into the URL and chips show the parsed terms', async () => {
    mockFetch({ loggedIn: true, findings: [finding(1)] });
    const { history } = renderApp('/findings');
    const input = await screen.findByRole('textbox', { name: 'Filter findings' });
    await userEvent.type(input, 'risk:high');
    await waitFor(() => expect(history.location.search).toContain('q=risk%3Ahigh'));
    expect(await screen.findByRole('button', { name: 'Remove filter risk:high' })).toBeInTheDocument();
  });

  it('a 500 shows the problem with its request id and a retry', async () => {
    mockFetch({ loggedIn: true, findings: 'error' });
    const { container } = renderApp('/findings');
    expect(await screen.findByText('Findings could not be loaded', undefined, { timeout: 4000 })).toBeInTheDocument();
    expect(screen.getByText('req_1')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('Policies shows the policy in force from the server, and no number of its own', async () => {
    mockFetch({ loggedIn: true, findings: [] });
    renderApp('/policies');
    expect(await screen.findByRole('heading', { level: 1, name: 'Policies' })).toBeInTheDocument();
    expect(screen.queryByText(/Not built yet/)).toBeNull();
    // read from /api/v1/scoring: the whole-tenant default or custom line, the SLA matrix and the factors
    expect(await screen.findByText(/This page only shows it/)).toBeInTheDocument();
    expect(await screen.findByText('No deadline is longer than 365 days.')).toBeInTheDocument();
    expect(screen.getByRole('table', { name: 'Factors' })).toBeInTheDocument();
    // the table that used to be drawn from invented numbers is gone
    expect(screen.queryByText('Jira + Slack + In-App')).toBeNull();
  });

  it('mutating calls send X-CSRF-Token from the session', async () => {
    const calls = mockFetch({ loggedIn: true, findings: [] });
    renderApp('/findings');
    await screen.findByText('No findings yet');
    const { post } = await import('@/api');
    await post('/auth/tenant', { tenant: 'globex' });
    const last = calls[calls.length - 1]!;
    expect(last.method).toBe('POST');
    expect(last.headers['X-CSRF-Token']).toBe('csrf-1');
  });
});
