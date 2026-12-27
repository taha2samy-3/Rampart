import { render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { describe, expect, it, vi } from 'vitest';
import { I18nextProvider } from 'react-i18next';
import i18n from '@/lib/i18n';
import { TicketsQueueView } from './TicketsQueueView';

vi.mock('@/app/useAccess', () => ({
  useAccess: () => ({ can: () => true }),
}));

vi.mock('@/api', async (orig) => {
  const actual = await orig<typeof import('@/api')>();
  return {
    ...actual,
    listTickets: vi.fn().mockResolvedValue({
      configured: true,
      outbox: [],
      tickets: [
        {
          id: 't-1',
          finding_id: 'f-1',
          external_ref: 'SEC-1',
          url: 'javascript:alert(1)',
          connector: 'jira',
          state: 'open',
          finding_count: 1,
          updated_at: '2026-12-27T00:00:00Z',
        },
        {
          id: 't-2',
          finding_id: 'f-2',
          external_ref: 'SEC-2',
          url: 'https://jira.example.com/browse/SEC-2',
          connector: 'jira',
          state: 'open',
          finding_count: 2,
          updated_at: '2026-12-27T00:00:00Z',
        },
      ],
      failed: [],
    }),
  };
});

describe('TicketsQueueView URL safety', () => {
  it('renders unsafe javascript: URLs as plain text and keeps https: links', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <I18nextProvider i18n={i18n}>
          <TicketsQueueView />
        </I18nextProvider>
      </QueryClientProvider>,
    );
    expect(await screen.findByText('SEC-1')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'SEC-1' })).toBeNull();
    expect(screen.getByRole('link', { name: 'SEC-2' })).toHaveAttribute('href', 'https://jira.example.com/browse/SEC-2');
  });
});
