import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { axe } from 'vitest-axe';
import { mockFetch, renderApp } from '@/test/helpers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe('the Package registries tab (W2)', () => {
  it('says honestly that no registry is configured', async () => {
    mockFetch({ loggedIn: true, role: 'admin' });
    const { container } = renderApp('/feeds');
    await userEvent.click(await screen.findByRole('tab', { name: 'Package registries' }));
    expect(await screen.findByText('No package registry is configured.')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it('lists the configured registries', async () => {
    mockFetch({
      loggedIn: true,
      role: 'admin',
      registries: [
        { origin: 'cluster', name: 'npm-public', spec: { enabled: true, ecosystem: 'npm', url: 'https://registry.npmjs.org', cacheValidity: '24h' } },
      ],
    });
    const { container } = renderApp('/feeds');
    await userEvent.click(await screen.findByRole('tab', { name: 'Package registries' }));
    expect(await screen.findByText('npm-public')).toBeInTheDocument();
    expect(screen.getByText('https://registry.npmjs.org')).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });
});

describe('component policies and snapshots (W5, W8)', () => {
  it('Policies shows an honest empty state when no component policy exists', async () => {
    mockFetch({ loggedIn: true, role: 'admin' });
    renderApp('/policies');
    expect(await screen.findByText('No component policy is configured.')).toBeInTheDocument();
  });

  it('Policies lists a configured component policy', async () => {
    mockFetch({
      loggedIn: true,
      role: 'admin',
      componentPolicies: [
        { origin: 'cluster', name: 'no-internal-leak', spec: { mode: 'enforce', rules: [{ id: 'r1', when: 'component.internal' }] } },
      ],
    });
    renderApp('/policies');
    expect(await screen.findByText('no-internal-leak')).toBeInTheDocument();
    expect(screen.getByText('enforce')).toBeInTheDocument();
  });

  it('Overview shows an honest empty state when no snapshot exists', async () => {
    mockFetch({ loggedIn: true, role: 'admin' });
    renderApp('/overview');
    expect(await screen.findByText('No daily snapshot recorded yet.')).toBeInTheDocument();
  });

  it('Overview renders tenant scan coverage gaps with team and missing categories (B4/B6)', async () => {
    mockFetch({
      loggedIn: true,
      role: 'admin',
      coverage: [
        {
          application_id: 'app-1',
          slug: 'payments',
          name: 'Payments API',
          team: 'platform-sec',
          covered_categories: ['sast', 'sca'],
          missing_categories: ['container', 'secret'],
        },
      ],
    });
    renderApp('/overview');
    expect(await screen.findByText('Payments API')).toBeInTheDocument();
    expect(screen.getByText('platform-sec')).toBeInTheDocument();
    expect(screen.getByText('Missing: container, secret')).toBeInTheDocument();
  });
});
