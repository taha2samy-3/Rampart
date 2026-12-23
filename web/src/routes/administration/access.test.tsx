import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { app, finding, mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const bn = (id: string, subject: string, role: string, appName: string) => ({ id, subject, role, application_id: 'app-1', application_name: appName, managed_by: 'api', created_by: 'user:boss@acme.example', created_at: '2026-11-01T00:00:00Z' });

describe('access: a role on one application', () => {
  const two = () => {
    const f1 = finding(1);
    f1.finding.application_id = 'app-1';
    const f2 = finding(2);
    f2.finding.application_id = 'app-2';
    return [f1, f2];
  };

  it('a tenant viewer who is a triager on one application is offered a decision there', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', access: { 'app-1': 'triager' }, findings: two() });
    renderApp('/findings?sel=f-1');
    const insp = await screen.findByRole('complementary', { name: 'Finding details' });
    expect(await within(insp).findByRole('button', { name: 'Change state' })).toBeInTheDocument();
  });

  it('and is not offered it on another application', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', access: { 'app-1': 'triager' }, findings: two() });
    renderApp('/findings?sel=f-2');
    const insp = await screen.findByRole('complementary', { name: 'Finding details' });
    await within(insp).findByRole('heading', { name: 'Finding 2' });
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Change state' })).toBeNull());
  });

  it('an owner lists, adds and removes access, and is offered only the applications they own', async () => {
    const calls = mockFetch({
      loggedIn: true, role: 'viewer', access: { 'app-1': 'owner' }, apps: [app(1), app(2)],
      bindings: [bn('bn1', 'omar@acme.example', 'triager', 'Application 1')],
    });
    renderApp('/administration');
    const table = await screen.findByRole('table', { name: 'Access bindings' });
    expect(within(table).getByText('omar@acme.example')).toBeInTheDocument();
    expect(await axe(table)).toHaveNoViolations();

    const appSelect = screen.getByRole('combobox', { name: 'Where' });
    expect(within(appSelect).getAllByRole('option').map((o) => o.textContent)).toEqual(['Choose where', 'Application 1']);
    expect(screen.getByRole('button', { name: 'Give access' })).toBeDisabled();
    await userEvent.type(screen.getByLabelText('E-mail or token subject'), 'bob@acme.example');
    await userEvent.selectOptions(appSelect, 'Application 1');
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Role' }), 'maintainer');
    await userEvent.click(screen.getByRole('button', { name: 'Give access' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'POST' && c.url === '/api/v1/access-bindings')).toBe(true));
    const post = calls.find((c) => c.method === 'POST' && c.url === '/api/v1/access-bindings')!;
    expect(JSON.parse(post.body!)).toEqual({ subject: 'bob@acme.example', subjectKind: 'user', role: 'maintainer', applicationId: 'app-1' });

    await userEvent.click(within(table).getByRole('button', { name: 'Remove triager access of omar@acme.example on Application 1' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'DELETE' && c.url === '/api/v1/access-bindings/bn1')).toBe(true));
  });

  it('an administrator gives a group a role on the whole tenant, for one identity provider', async () => {
    const calls = mockFetch({
      loggedIn: true, role: 'admin', apps: [app(1)], hierarchy: [{ path: 'fintech.payments', name: 'Payments' }], bindings: [],
      identityProviders: [{ id: 'i1', name: 'okta', type: 'oidc', scope: 'tenant', enabled: true, display_name: 'Okta' }],
    });
    renderApp('/administration');
    await screen.findByText('No one has been given a role here yet.');
    const where = screen.getByRole('combobox', { name: 'Where' });
    await waitFor(() => expect(within(where).getAllByRole('option').map((o) => o.textContent)).toEqual(['Choose where', 'The whole tenant', 'Everything under fintech.payments', 'Application 1']));
    const role = screen.getByRole('combobox', { name: 'Role' });
    expect(within(role).queryByRole('option', { name: 'Admin' })).toBeNull();

    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Kind' }), 'Group');
    await userEvent.type(screen.getByLabelText('Group name'), 'Payments Devs');
    expect(screen.getByLabelText('Group name')).toHaveAccessibleDescription(/letter for letter/);
    await userEvent.selectOptions(await screen.findByRole('combobox', { name: 'Identity provider' }), 'Okta');
    await userEvent.selectOptions(where, 'The whole tenant');
    await userEvent.selectOptions(role, 'Admin');
    await userEvent.click(screen.getByRole('button', { name: 'Give access' }));
    const posts = () => calls.filter((c) => c.method === 'POST' && c.url === '/api/v1/access-bindings').map((c) => JSON.parse(c.body!) as unknown);
    await waitFor(() => expect(posts()).toEqual([{ subject: 'Payments Devs', subjectKind: 'group', idp: 'okta', role: 'admin', tenantScope: true }]));

    // admin is a role on the whole tenant only: another place takes it back to owner
    await userEvent.selectOptions(where, 'Everything under fintech.payments');
    expect(role).toHaveDisplayValue('Owner');
    await userEvent.type(screen.getByLabelText('Group name'), 'x');
    await userEvent.click(screen.getByRole('button', { name: 'Give access' }));
    await waitFor(() => expect(posts()[1]).toEqual({ subject: 'x', subjectKind: 'group', idp: 'okta', role: 'owner', hierarchyPath: 'fintech.payments' }));
  });

  it('says who, where and from which resource, and removes only what was given here', async () => {
    mockFetch({
      loggedIn: true, role: 'admin', apps: [app(1)],
      bindings: [
        { ...bn('b1', 'devs', 'triager', 'Application 1'), subject_kind: 'group', idp: 'okta', managed_by: 'k8s', resource: 'acme/devs', created_by: 'resource:acme/devs' },
        { ...bn('b2', 'devs', 'triager', 'later'), application_id: undefined, subject_kind: 'group', managed_by: 'k8s', resource: 'acme/devs' },
        { ...bn('b3', 'sec', 'admin', ''), application_id: undefined, subject_kind: 'group', tenant_scope: true },
        { ...bn('b4', 'eve@acme.example', 'owner', ''), application_id: undefined, hierarchy_path: 'fintech' },
        { ...bn('b5', 'old@acme.example', 'viewer', 'Application 1'), managed_by: 'k8s' },
      ],
    });
    renderApp('/administration');
    const table = await screen.findByRole('table', { name: 'Access bindings' });
    const row = (i: number) => within(within(table).getAllByRole('row')[i]!);
    expect(row(1).getByText('signed in with okta')).toBeInTheDocument();
    expect(row(1).getByText('Group')).toBeInTheDocument();
    expect(row(1).getByText('From acme/devs')).toHaveAttribute('title', expect.stringContaining('Change it there'));
    expect(row(1).queryByRole('button')).toBeNull();
    expect(row(2).getByText('later (no such application yet)')).toBeInTheDocument();
    expect(row(3).getByText('The whole tenant')).toBeInTheDocument();
    expect(row(3).getByRole('button', { name: 'Remove admin access of sec on The whole tenant' })).toBeEnabled();
    expect(row(4).getByText('Everything under fintech')).toBeInTheDocument();
    // a row that an older "rampart apply" wrote has no resource, so it is removed here
    expect(row(5).getByRole('button', { name: /Remove viewer access of old@acme.example/ })).toBeEnabled();
    expect(await axe(table)).toHaveNoViolations();
  });

  it('an owner of a hierarchy node gives access under it, and not on the tenant or beside it', async () => {
    mockFetch({
      loggedIn: true, role: 'viewer', access: { 'app-1': 'owner' }, hierarchyAccess: { fintech: 'owner', ops: 'triager' }, apps: [app(1), app(2)], bindings: [],
      hierarchy: [{ path: 'fintech', name: 'f' }, { path: 'fintech.payments', name: 'p' }, { path: 'fintechx', name: 'x' }, { path: 'ops', name: 'o' }],
    });
    renderApp('/administration');
    const where = await screen.findByRole('combobox', { name: 'Where' });
    await waitFor(() => expect(within(where).getAllByRole('option').map((o) => o.textContent)).toEqual(['Choose where', 'Everything under fintech', 'Everything under fintech.payments', 'Application 1']));
  });

  it('is not offered to someone who owns nothing', async () => {
    const calls = mockFetch({ loggedIn: true, role: 'triager', access: { 'app-1': 'maintainer' } });
    renderApp('/administration');
    await screen.findByText('Only administrators, and roles with the permission audit.read, can read the audit log.');
    expect(screen.queryByRole('heading', { name: 'Access' })).toBeNull();
    expect(calls.some((c) => c.url.startsWith('/api/v1/access-bindings'))).toBe(false);
  });
});
