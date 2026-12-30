import { render, screen, waitFor, within } from '@testing-library/react';
import { I18nextProvider } from 'react-i18next';
import i18n from '@/lib/i18n';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { finding, mockFetch, renderApp } from '@/test/helpers';

afterEach(() => vi.unstubAllGlobals());

const lodash = { ecosystem: 'npm', latest_version: '5.0.1', latest_published_at: '2026-11-02T00:00:00Z', latest_registry: 'cluster/npm', outdated: 'major' };
const loc = (name: string, installed: string, fixed?: string, type = 'npm') => ({
  package: { purl: `pkg:${type}/${name}@${installed}`, purl_base: `pkg:${type}/${name}`, component_name: name, installed_version: installed, fixed_version: fixed },
});
const row = (i: number, location: unknown, pkg?: unknown) => {
  const f = finding(i);
  return { ...f, finding: { ...f.finding, vulnerability_id: 'CVE-2026-1000', location }, ...(pkg ? { package: pkg } : {}) } as unknown as ReturnType<typeof finding>;
};
const cells = async (title: string) => {
  const rows = await screen.findAllByRole('row');
  return rows.find((r) => within(r).queryByText(title))!;
};

// D263: a finding of a package says that a newer version of the package exists.
describe('the newest version, in the table of findings', () => {
  it('gives the newest version and the version with the fix, and says when it is not known or there is none newer', async () => {
    mockFetch({
      loggedIn: true,
      findings: [
        row(1, loc('lodash', '4.17.20', '4.17.21'), lodash), row(2, loc('six', '1.17.0'), { ecosystem: 'pypi', latest_version: '1.17.0', outdated: 'current' }),
        row(3, loc('glibc', '2.36', undefined, 'deb/debian'), {}), row(4, { file_path: 'a.go' }),
      ],
    });
    renderApp('/findings');
    expect(await screen.findByRole('columnheader', { name: 'Newest version' })).toBeInTheDocument();
    const one = await cells('Finding 1');
    expect(within(one).getByText('5.0.1')).toBeInTheDocument();
    expect(within(one).getByText('Fixed in 4.17.21')).toBeInTheDocument();
    expect(within(one).getByTitle('5.0.1, a major version behind. Fixed in 4.17.21')).toBeInTheDocument();
    const two = await cells('Finding 2');
    expect(within(two).getByText('Up to date')).toBeInTheDocument();
    expect(within(two).getByText('No fix reported')).toBeInTheDocument();
    expect(within(await cells('Finding 3')).getByText('Not known')).toBeInTheDocument();
    expect(within(await cells('Finding 4')).queryByText('Not known')).toBeNull(); // a finding in code has no package
  });

  it('has no such column when no finding is of a package', async () => {
    mockFetch({ loggedIn: true, findings: [finding(1)] });
    renderApp('/findings');
    await cells('Finding 1');
    expect(screen.queryByRole('columnheader', { name: 'Newest version' })).toBeNull();
  });

  it('filters on the findings with a fix', async () => {
    const calls = mockFetch({ loggedIn: true, findings: [finding(1)] });
    renderApp('/findings');
    await cells('Finding 1');
    await userEvent.click(screen.getByRole('checkbox', { name: 'A fix is known' }));
    await waitFor(() => expect(calls.some((c) => decodeURIComponent(c.url).includes('fix:true'))).toBe(true));
  });
});

describe('the newest version, on the vulnerability', () => {
  const impact = (packages: unknown[]) => ({ id: 'CVE-2026-1000', findings: 3, open: 3, applications: [], packages });

  it('lists the affected packages with the installed, the fixed and the newest version', async () => {
    mockFetch({
      loggedIn: true,
      vuln: { record: { id: 'CVE-2026-1000' }, impact: impact([
        { name: 'lodash', purl_base: 'pkg:npm/lodash', installed_version: '4.17.20', fixed_version: '4.17.21', open: 2, ...lodash },
        { name: 'glibc', purl_base: 'pkg:deb/debian/glibc', installed_version: '2.36', open: 1 },
      ]) },
    });
    const { container } = renderApp('/vulnerabilities/CVE-2026-1000');
    const table = await screen.findByRole('table', { name: 'Affected packages' });
    expect(within(table).getByRole('row', { name: /lodash/ })).toHaveTextContent('4.17.20');
    expect(within(table).getByRole('row', { name: /lodash/ })).toHaveTextContent('4.17.21');
    expect(within(table).getByRole('row', { name: /lodash/ })).toHaveTextContent('5.0.1');
    expect(within(table).getByRole('row', { name: /glibc/ })).toHaveTextContent('Not known');
    expect(await axe(container)).toHaveNoViolations();
  });

  it('has no table when no finding of it names a package', async () => {
    mockFetch({ loggedIn: true, vuln: { record: { id: 'CVE-2026-1000' }, impact: impact([]) } });
    renderApp('/vulnerabilities/CVE-2026-1000');
    await screen.findByRole('heading', { level: 1, name: 'CVE-2026-1000' });
    expect(screen.queryByRole('table', { name: 'Affected packages' })).toBeNull();
  });
});

describe('the newest version, on the finding', () => {
  const open = async (pkg: unknown) => {
    const r = row(1, loc('lodash', '4.17.20', '4.17.21'), pkg);
    mockFetch({ loggedIn: true, findings: [r], occurrences: [{ id: 'o1', location: r.finding.location }], vuln: { record: { id: 'CVE-2026-1000' } } });
    renderApp('/findings/f-1');
    await screen.findByRole('heading', { level: 1, name: 'Finding 1' });
  };

  it('says which it is, how far behind the installed one is, and since when it is out', async () => {
    await open(lodash);
    const fact = (await screen.findByText('Newest version')).closest('div, dl')!;
    expect(fact).toHaveTextContent(/5\.0\.1, a major version behind, published/);
  });

  it('says why it is not known, and leads to the registries', async () => {
    await open({ ecosystem: 'npm' });
    expect(await screen.findByText(/No package registry is declared for npm/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'See the package registries' })).toHaveAttribute('href', expect.stringContaining('/feeds?tab=registries'));
  });

  it('says what the registry answered when the last check failed', async () => {
    await open({ ecosystem: 'npm', latest_error: 'cluster/npm: HTTP 502' });
    expect(await screen.findByText(/The last check failed: cluster\/npm: HTTP 502\./)).toBeInTheDocument();
  });
});

import { formatRefVersion } from './NewestVersion';
import { InstalledVersion, LatestVersion } from './VersionCells';
import type { PackageRow } from './packages';

it('the link opens the registries, not the feeds', async () => {
  mockFetch({ loggedIn: true });
  renderApp('/feeds?tab=registries');
  expect(await screen.findByRole('tab', { name: /registries/i, selected: true })).toBeInTheDocument();
});

describe('pinned GitHub Actions SHA rendering', () => {
  const baseRow = (overrides: Partial<PackageRow>): PackageRow => ({
    purl: 'pkg:github/actions/checkout@11bd71901bb5b14a51823b1670d0081c744f12a0',
    name: 'actions/checkout',
    version: '11bd71901bb5b14a51823b1670d0081c744f12a0',
    type: 'github',
    vulnerabilities: 0,
    licenses: [],
    license_expression: null,
    license_ids: [],
    licenses_not_recognised: [],
    license_groups: [],
    ...overrides,
  });

  it('shows short SHA with resolved tag and commit count behind', async () => {
    const r = row(1, loc('actions/checkout', '11bd71901bb5b14a51823b1670d0081c744f12a0', undefined, 'github'), {
      ecosystem: 'github',
      latest_version: 'v4.2.2',
      latest_commit: '11bd71901bb5b14a51823b1670d0081c744f12a0',
      installed_tag: 'v4.1.0',
      compare_status: 'behind',
      behind_by: 12,
      outdated: 'behind',
    });
    mockFetch({ loggedIn: true, findings: [r], occurrences: [{ id: 'o1', location: r.finding.location }], vuln: { record: { id: 'CVE-2026-1000' } } });
    renderApp('/findings/f-1');
    await screen.findByRole('heading', { level: 1, name: 'Finding 1' });
    const fact = (await screen.findByText('Newest version')).closest<HTMLElement>('div, dl')!;
    expect(fact).toHaveTextContent(/v4\.2\.2, 12 commits behind/);
    expect(within(fact).getByText('v4.2.2').parentElement).toHaveAttribute('title', expect.stringContaining('commit 11bd719'));
  });

  it('shows diverged and resolved tag in package version cells', () => {
    render(
      <I18nextProvider i18n={i18n}>
        <div>
          <InstalledVersion p={baseRow({ installed_tag: 'v4.1.0' })} />
          <LatestVersion p={baseRow({ latest_version: 'v4.2.2', compare_status: 'diverged', latest_commit: 'abcdef0123456789' })} />
        </div>
      </I18nextProvider>,
    );
    expect(screen.getByText('11bd719 (v4.1.0)')).toBeInTheDocument();
    expect(screen.getByText('Diverged')).toBeInTheDocument();
    expect(screen.getByTitle(/commit abcdef0/)).toBeInTheDocument();
  });

  it('shows ahead compare status honestly', () => {
    render(
      <I18nextProvider i18n={i18n}>
        <LatestVersion p={baseRow({ latest_version: 'v4.2.2', compare_status: 'ahead' })} />
      </I18nextProvider>,
    );
    expect(screen.getByText('Ahead of latest tag')).toBeInTheDocument();
  });
});

it('shortens a commit and not a version made of digits', () => {
  expect(formatRefVersion('11bd71901bb5b14a51823b1670d0081c744f12a0')).toBe('11bd719');
  expect(formatRefVersion('1'.repeat(40))).toBe('1111111');
  expect(formatRefVersion('20240131123456')).toBe('20240131123456');
});
