import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import type { MyAccess, RoleItem } from '@/api/types';
import { heldAnywhere, heldOn, heldUnder, PERMISSIONS } from '@/lib/access';
import catalogue from '@/test/roles.json';
import { app, finding, mockFetch, renderApp } from '@/test/helpers';
import { roleRows, rolesToGive } from './roles';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const builtin = catalogue.items as RoleItem[];
const of = (role: string) => builtin.find((r) => r.role === role)!.permissions;
const custom = (name: string, extra: string[], over: Partial<RoleItem> = {}): RoleItem => {
  const base = over.extends ?? 'viewer';
  return { role: `custom:${name}`, custom: true, extends: base, permissions: [...of(base), ...extra], resource: `acme/${name}`, ...over };
};
const holding = (over: Partial<MyAccess>): MyAccess => ({
  role: 'viewer', permissions: of('viewer'), applications: {}, application_permissions: {}, hierarchies: {}, hierarchy_permissions: {}, ...over,
});

describe('permissions: what the caller holds where', () => {
  it('knows every permission of the server, and no other', () => {
    expect([...PERMISSIONS]).toEqual(catalogue.permissions.map((p) => p.name));
  });

  it('reads an application from its own list, and any other from the tenant', () => {
    const a = holding({ application_permissions: { 'app-1': of('triager') } });
    expect(heldOn(a, 'app-1')).toContain('findings.triage');
    expect(heldOn(a, 'app-2')).toEqual(['read']);
    expect(heldOn(a, undefined)).toEqual(['read']);
  });

  it('holds a role on a node for everything under it, and for nothing beside it', () => {
    const a = holding({ hierarchy_permissions: { fintech: of('owner') } });
    expect(heldUnder(a, 'fintech')).toContain('access.manage');
    expect(heldUnder(a, 'fintech.payments.cards')).toContain('access.manage');
    expect(heldUnder(a, 'fintechx')).toEqual(['read']);
    expect(heldUnder(a, 'ops.fintech')).toEqual(['read']);
  });

  it('finds a permission wherever it is held', () => {
    expect(heldAnywhere(holding({}), 'findings.triage')).toBe(false);
    expect(heldAnywhere(holding({ permissions: of('triager') }), 'findings.triage')).toBe(true);
    expect(heldAnywhere(holding({ application_permissions: { a: of('triager') } }), 'findings.triage')).toBe(true);
    expect(heldAnywhere(holding({ hierarchy_permissions: { n: of('triager') } }), 'findings.triage')).toBe(true);
  });
});

describe('the roles that can be given', () => {
  const names = (a: MyAccess, place: Parameters<typeof rolesToGive>[2], more: RoleItem[] = []) => rolesToGive([...builtin, ...more], a, place).map((r) => r.role);
  const auditor = custom('auditor', ['audit.read']);

  it('nobody gives more than they hold in the place', () => {
    const owner = holding({ application_permissions: { 'app-1': of('owner') } });
    expect(names(owner, { applicationId: 'app-1' }, [auditor, custom('closer', ['closes.decide'])])).toEqual(['viewer', 'triager', 'maintainer', 'owner', 'custom:closer']);
    expect(names(owner, { applicationId: 'app-2' })).toEqual(['viewer']);
    expect(names(owner, { tenantScope: true })).toEqual(['viewer']);
    const gives = holding({ application_permissions: { 'app-1': ['read', 'access.manage'] } });
    expect(names(gives, { applicationId: 'app-1' })).toEqual(['viewer']);
  });

  it('admin is a role on the whole tenant only', () => {
    const admin = holding({ role: 'admin', permissions: of('admin') });
    expect(names(admin, { tenantScope: true }, [auditor])).toEqual(['viewer', 'triager', 'maintainer', 'owner', 'admin', 'custom:auditor']);
    expect(names(admin, { applicationId: 'app-1' }, [auditor])).toEqual(['viewer', 'triager', 'maintainer', 'owner', 'custom:auditor']);
    expect(names(admin, { hierarchyPath: 'fintech' })).toEqual(['viewer', 'triager', 'maintainer', 'owner']);
  });

  it('a role that gives nothing is not offered', () => {
    const admin = holding({ role: 'admin', permissions: of('admin') });
    expect(names(admin, { tenantScope: true }, [custom('twice', [], { permissions: [], problem: 'two CustomRoles of this tenant are named "twice": rename one' }), custom('empty', [], { permissions: [] })])).toEqual(
      ['viewer', 'triager', 'maintainer', 'owner', 'admin'],
    );
  });

  it('says what each role adds to the one under it', () => {
    const rows = roleRows([...builtin, custom('auditor', ['audit.read']), custom('same', [], { extends: 'triager' })]);
    expect(rows.map((r) => r.base)).toEqual([undefined, 'viewer', 'triager', 'maintainer', 'owner', 'viewer', 'triager']);
    expect(rows[0]!.adds).toEqual(['read']);
    expect(rows[3]!.adds).toEqual(['access.manage']);
    expect(rows[5]!.adds).toEqual(['audit.read']);
    expect(rows[6]!.adds).toEqual([]);
  });
});

describe('Administration: roles', () => {
  const roles = [
    custom('auditor', ['audit.read', 'reports.download'], { display_name: 'Auditor', description: 'Reads all, changes nothing.' }),
    custom('twice', [], { permissions: [], problem: 'two CustomRoles of this tenant are named "twice": rename one' }),
    custom('late', ['closes.decide'], { extends: 'triager', error: 'permissions[1]: there is no permission "x"' }),
    custom('same', [], { extends: 'triager' }),
  ];

  it('lists what each role allows, where it is from and what is wrong with it', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', customRoles: roles });
    renderApp('/administration');
    const list = await screen.findByRole('list', { name: 'Roles and what they allow' });
    const item = (name: string) => within(within(list).getByRole('heading', { name }).closest('li')!);
    expect(within(list).getAllByRole('heading').map((h) => h.textContent)).toEqual(['Viewer', 'Triager', 'Maintainer', 'Owner', 'Admin', 'Auditor', 'custom:twice', 'custom:late', 'custom:same']);
    expect(item('Owner').getByText('Everything the role Maintainer allows, and:')).toBeInTheDocument();
    expect(item('Owner').getByText('Give and take away roles, up to what one holds')).toBeInTheDocument();
    expect(item('Owner').queryByText('Confirm or discard a mass close that is held back')).toBeNull();

    const auditor = item('Auditor');
    expect(auditor.getByText('custom:auditor')).toBeInTheDocument();
    expect(auditor.getByText('From acme/auditor')).toBeInTheDocument();
    expect(auditor.getByText('Reads all, changes nothing.')).toBeInTheDocument();
    expect(auditor.getByText('Everything the role Viewer allows, and:')).toBeInTheDocument();
    expect(auditor.getByTitle('audit.read')).toHaveTextContent('Read and download the audit log (whole tenant only)');
    expect(auditor.getByTitle('reports.download')).not.toHaveTextContent('whole tenant only');

    expect(item('custom:twice').getByText('This role gives nothing: two CustomRoles of this tenant are named "twice": rename one')).toBeInTheDocument();
    expect(item('custom:late').getByText(/The last change was refused: permissions\[1\]/)).toBeInTheDocument();
    expect(item('custom:late').getByTitle('closes.decide')).toBeInTheDocument();
    expect(item('custom:same').getByText('The same as the role Triager: it adds nothing.')).toBeInTheDocument();
    expect(screen.queryByText('This tenant has no roles of its own yet.')).toBeNull();
    expect(await axe(list)).toHaveNoViolations();
  });

  it('says when the tenant has none of its own', async () => {
    mockFetch({ loggedIn: true, role: 'viewer' });
    renderApp('/administration');
    expect(await screen.findByText('This tenant has no roles of its own yet.')).toBeInTheDocument();
  });

  it('says when they cannot be read', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', customRoles: 'error' });
    renderApp('/administration');
    expect(await screen.findByText('The roles could not be loaded.')).toBeInTheDocument();
  });

  it('a custom role is given like any other, and one that is gone says so in the table', async () => {
    const calls = mockFetch({
      loggedIn: true, role: 'admin', apps: [app(1)], customRoles: roles,
      bindings: [
        { id: 'b1', subject: 'team', subject_kind: 'group', role: 'custom:auditor', tenant_scope: true, managed_by: 'api', created_by: 'user:b@acme.example', created_at: '2026-11-01T00:00:00Z' },
        { id: 'b2', subject: 'old@acme.example', role: 'custom:gone', application_id: 'app-1', application_name: 'Application 1', managed_by: 'api', created_by: 'user:b@acme.example', created_at: '2026-11-01T00:00:00Z', problem: 'there is no CustomRole "gone" in this tenant' },
      ],
    });
    renderApp('/administration');
    const table = await screen.findByRole('table', { name: 'Access bindings' });
    await within(table).findByText('Auditor');
    expect(within(table).getByText('Gives nothing: there is no CustomRole "gone" in this tenant')).toBeInTheDocument();
    expect(within(table).getByRole('button', { name: 'Remove Auditor access of team on The whole tenant' })).toBeEnabled();
    expect(await axe(table)).toHaveNoViolations();

    const role = screen.getByRole('combobox', { name: 'Role' });
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Where' }), 'The whole tenant');
    expect(within(role).queryByRole('option', { name: 'custom:twice' })).toBeNull();
    await userEvent.selectOptions(role, 'Auditor');
    await userEvent.type(screen.getByLabelText('E-mail or token subject'), 'lina@acme.example');
    await userEvent.click(screen.getByRole('button', { name: 'Give access' }));
    await waitFor(() => {
      const posts = calls.filter((c) => c.method === 'POST' && c.url === '/api/v1/access-bindings').map((c) => JSON.parse(c.body!) as unknown);
      expect(posts).toEqual([{ subject: 'lina@acme.example', subjectKind: 'user', role: 'custom:auditor', tenantScope: true }]);
    });
  });

  it('someone who only manages access is offered the roles they hold themselves', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', access: { 'app-1': 'custom:doorkeeper' }, apps: [app(1), app(2)], bindings: [], customRoles: [custom('doorkeeper', ['access.manage'], { extends: 'triager' })] });
    renderApp('/administration');
    await screen.findByRole('option', { name: 'Application 1' });
    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Where' }), 'Application 1');
    const role = screen.getByRole('combobox', { name: 'Role' });
    await waitFor(() => expect(within(role).getAllByRole('option').map((o) => o.textContent)).toEqual(['Viewer', 'Triager', 'custom:doorkeeper']));
  });
});

describe('screens ask for a permission, not for a role', () => {
  it('a viewer whose role on the tenant adds audit.read reads the audit log', async () => {
    mockFetch({ loggedIn: true, role: 'viewer', tenantPermissions: ['audit.read'], audit: [{ items: [] }] });
    renderApp('/administration');
    expect(await screen.findByLabelText('Filter by what')).toBeInTheDocument();
    expect(screen.queryByText(/^Only administrators/)).toBeNull();
  });

  it('a custom role with findings.triage on one application decides there', async () => {
    const f = finding(1);
    f.finding.application_id = 'app-1';
    mockFetch({ loggedIn: true, role: 'viewer', access: { 'app-1': 'custom:helper' }, customRoles: [custom('helper', ['findings.triage'])], findings: [f] });
    renderApp('/findings?sel=f-1');
    const insp = await screen.findByRole('complementary', { name: 'Finding details' });
    expect(await within(insp).findByRole('button', { name: 'Change state' })).toBeInTheDocument();
  });

  it('and one without it does not, whatever it extends in name', async () => {
    const f = finding(1);
    f.finding.application_id = 'app-1';
    mockFetch({ loggedIn: true, role: 'viewer', access: { 'app-1': 'custom:reader' }, customRoles: [custom('reader', ['reports.download'])], findings: [f] });
    renderApp('/findings?sel=f-1');
    const insp = await screen.findByRole('complementary', { name: 'Finding details' });
    await within(insp).findByRole('heading', { name: 'Finding 1' });
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Change state' })).toBeNull());
  });

  it('while the roles on single places cannot be read, the role on the tenant decides', async () => {
    const f = finding(1);
    f.finding.application_id = 'app-1';
    mockFetch({ loggedIn: true, role: 'triager', accessFails: true, findings: [f] });
    renderApp('/findings?sel=f-1');
    const insp = await screen.findByRole('complementary', { name: 'Finding details' });
    expect(await within(insp).findByRole('button', { name: 'Change state' })).toBeInTheDocument();
  });
});
