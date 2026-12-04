import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { appPage, mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

const appId = '01a1e562-93be-7b79-9762-615a097742e5';
const app = appPage(1, { id: appId, slug: 'shop', name: 'Shop' });

const base = { version: '1.0.0', type: 'maven', track: 'main', asset_id: 'a-1', asset_name: 'shop', application_name: 'Shop', vulnerabilities: 0 };
const billing = {
  ...base,
  name: 'billing',
  purl: 'pkg:maven/com.acme/billing@1.0.0',
  internal: true,
  component_type: 'library',
  supplier: 'Acme Corp',
  authors: ['Jane Doe', 'John Roe'],
  publisher: 'Acme',
  copyright: 'Copyright 2024 Acme',
  cpe: 'cpe:2.3:a:acme:billing:1.0.0:*:*:*:*:*:*:*',
  external_refs: [
    { type: 'vcs', url: 'https://github.com/acme/billing' },
    { type: 'vcs', url: 'git+ssh://git@github.com/acme/billing.git' },
  ],
};
const lodash = { ...base, name: 'lodash', type: 'npm', purl: 'pkg:npm/lodash@4.17.21' };

// docs/54 W7, D160: the identity a package's SBOM states is shown on request; a package whose SBOM states none offers
// nothing to open, and nothing is invented for it.
describe('Component identity in the SBOM & Packages section', () => {
  it('shows the stated identity, marks internal packages, and links only web addresses', async () => {
    mockFetch({ loggedIn: true, appPages: { [appId]: app }, inventory: { components: [billing, lodash] } });
    renderApp(`/applications/${appId}`);
    const table = await screen.findByRole('table', { name: 'Application packages table' });

    expect(within(table).getByText('Internal')).toBeInTheDocument();
    expect(within(table).queryByRole('button', { name: 'Identity of lodash' })).toBeNull();

    const toggle = within(table).getByRole('button', { name: 'Identity of billing' });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await userEvent.click(toggle);
    expect(within(table).getByRole('button', { name: 'Hide identity of billing' })).toHaveAttribute('aria-expanded', 'true');

    expect(within(table).getByText('Library')).toBeInTheDocument();
    expect(within(table).getByText('Acme Corp')).toBeInTheDocument();
    expect(within(table).getByText('Jane Doe, John Roe')).toBeInTheDocument();
    expect(within(table).getByText('Copyright 2024 Acme')).toBeInTheDocument();
    expect(within(table).getByText(billing.cpe)).toBeInTheDocument();
    expect(within(table).getByText(/does not match vulnerabilities by CPE/)).toBeInTheDocument();
    expect(within(table).getByText(/never sent to an external analyzer/)).toBeInTheDocument();
    expect(within(table).getByRole('link', { name: 'https://github.com/acme/billing' })).toHaveAttribute('rel', 'noopener noreferrer');
    expect(within(table).queryByRole('link', { name: /git\+ssh/ })).toBeNull();
    expect(within(table).getByText('git+ssh://git@github.com/acme/billing.git')).toBeInTheDocument();
  });

  it('has no accessibility violations with the identity open', async () => {
    mockFetch({ loggedIn: true, appPages: { [appId]: app }, inventory: { components: [billing, lodash] } });
    const { container } = renderApp(`/applications/${appId}`);
    const table = await screen.findByRole('table', { name: 'Application packages table' });
    await userEvent.click(within(table).getByRole('button', { name: 'Identity of billing' }));
    expect(await axe(container)).toHaveNoViolations();
  });
});
