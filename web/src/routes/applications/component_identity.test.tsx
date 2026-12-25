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

const open = async (name: string) => {
  const table = await screen.findByRole('table', { name: 'Application packages table' });
  await userEvent.click(within(table).getByRole('button', { name: new RegExp(name) }));
  return screen.findByRole('complementary', { name: 'Package' });
};

// docs/54 W7, D160: the identity a package's SBOM states is shown when the package is picked, and nothing is invented for
// a package whose SBOM states none.
describe('Component identity in the package details', () => {
  it('shows the stated identity, marks internal packages, and links only web addresses', async () => {
    mockFetch({ loggedIn: true, appPages: { [appId]: app }, inventory: { components: [billing, lodash] } });
    renderApp(`/applications/${appId}`);
    let pane = await open('billing');
    expect(within(pane).getByText('Library')).toBeInTheDocument();
    expect(within(pane).getByText('Acme Corp')).toBeInTheDocument();
    expect(within(pane).getByText('Jane Doe, John Roe')).toBeInTheDocument();
    expect(within(pane).getByText('Copyright 2024 Acme')).toBeInTheDocument();
    expect(within(pane).getByText(billing.cpe)).toBeInTheDocument();
    expect(within(pane).getByText(/does not match vulnerabilities by CPE/)).toBeInTheDocument();
    expect(within(pane).getByText(/never sent to an external analyzer/)).toBeInTheDocument();
    expect(within(pane).getByRole('link', { name: 'https://github.com/acme/billing' })).toHaveAttribute('rel', 'noopener noreferrer');
    expect(within(pane).queryByRole('link', { name: /git\+ssh/ })).toBeNull();
    expect(within(pane).getByText('git+ssh://git@github.com/acme/billing.git')).toBeInTheDocument();

    pane = await open('lodash');
    for (const term of ['Supplier', 'CPE', 'Origin', 'Type', 'Copyright']) expect(within(pane).queryByText(term)).toBeNull();
  });

  it('has no accessibility violations with the identity open', async () => {
    mockFetch({ loggedIn: true, appPages: { [appId]: app }, inventory: { components: [billing, lodash] } });
    const { container } = renderApp(`/applications/${appId}`);
    await open('billing');
    expect(await axe(container)).toHaveNoViolations();
  });
});
