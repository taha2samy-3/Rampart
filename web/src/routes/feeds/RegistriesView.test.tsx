import { describe, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import { axe } from 'vitest-axe';
import { renderApp, mockFetch } from '@/test/helpers';
import { RegistriesView } from './RegistriesView';

describe('RegistriesView', () => {
  it('renders empty state when no package registries are configured and passes axe', async () => {
    mockFetch();
    const { container } = renderApp(<RegistriesView />);
    await screen.findByText('No package registry is configured.');
    expect(await axe(container)).toHaveNoViolations();
  });

  it('renders configured registries', async () => {
    mockFetch({
      registries: [
        {
          origin: 'cluster',
          name: 'npm-public',
          spec: { enabled: true, ecosystem: 'npm', url: 'https://registry.npmjs.org', cacheValidity: '24h' },
        },
      ],
    });
    const { container } = renderApp(<RegistriesView />);
    await screen.findByText('npm-public');
    await screen.findByText('https://registry.npmjs.org');
    expect(await axe(container)).toHaveNoViolations();
  });
});
