import { screen } from '@testing-library/react';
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
});
