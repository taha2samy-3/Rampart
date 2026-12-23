import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe('the Identity Providers page (Phase 4 SAML/OIDC)', () => {
  it('renders honest empty state when no provider is configured and passes axe', async () => {
    mockFetch({ loggedIn: true, role: 'admin' });
    const { container } = renderApp('/identity-providers');
    expect(await screen.findByText('No identity provider is configured.')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('lists configured OIDC and SAML providers including SP metadata endpoint', async () => {
    mockFetch({
      loggedIn: true,
      role: 'admin',
      identityProviders: [
        {
          id: 'idp-1',
          scope: 'cluster',
          name: 'okta-saml',
          display_name: 'Okta SAML',
          type: 'saml',
          enabled: true,
          entity_id: 'https://okta.example/app',
          email_domains: ['acme.example', 'acme.org'],
          unapproved_domains: ['acme.org'],
          saml_metadata_endpoint: '/auth/saml/okta-saml/metadata',
        },
      ],
    });
    const { container } = renderApp('/identity-providers');
    expect(await screen.findByText('Okta SAML')).toBeInTheDocument();
    expect(screen.getByText('/auth/saml/okta-saml/metadata')).toBeInTheDocument();
    expect(screen.getByText('Waiting for approval: acme.org')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('says what a provider sent with SCIM, and copies the address to enter there', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    const user = userEvent.setup();
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    const base = { scope: 'tenant' as const, type: 'oidc' as const, enabled: true };
    mockFetch({
      loggedIn: true,
      role: 'admin',
      identityProviders: [
        { ...base, id: '1', name: 'okta', scim: { endpoint: '/scim/v2/acme/okta', users: 1412, switched_off: 37, groups: 1, last_change: '2026-12-20T10:00:00Z' } },
        { ...base, id: '2', name: 'entra', scim: { endpoint: '/scim/v2/acme/entra', users: 0, switched_off: 0, groups: 0 } },
        { ...base, id: '3', name: 'plain' },
      ],
    });
    const { container } = renderApp('/identity-providers');
    const okta = within((await screen.findByText('okta')).closest('tr')!);
    expect(okta.getByText('1,412 people, 1 group')).toBeInTheDocument();
    expect(okta.getByText('37 switched off')).toBeInTheDocument();
    const entra = within(screen.getByText('entra').closest('tr')!);
    expect(entra.getByText('Nothing yet')).toBeInTheDocument();
    expect(entra.queryByText(/switched off/)).toBeNull();
    const plain = within(screen.getByText('plain').closest('tr')!);
    expect(plain.getByText('Not connected')).toBeInTheDocument();
    expect(plain.queryByRole('button')).toBeNull();
    await user.click(okta.getByRole('button', { name: 'Copy the SCIM address of okta' }));
    expect(writeText).toHaveBeenCalledWith(`${window.location.origin}/scim/v2/acme/okta`);
    expect(await okta.findByText('Copied')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });
});
