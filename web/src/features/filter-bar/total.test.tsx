import { render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { describe, expect, it, vi } from 'vitest';
import '@/lib/i18n';
import { AppCtx, type AppContext } from '@/app/session';
import { BulkBar } from '@/features/bulk/BulkBar';
import { CONFIG, SESSION } from '@/test/helpers';
import { FilterBar } from './FilterBar';

const app = { config: CONFIG, session: SESSION, permissions: { role: 'viewer', permissions: [] } } as unknown as AppContext;
const wrap = (ui: React.ReactElement) =>
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <AppCtx.Provider value={app}>{ui}</AppCtx.Provider>
    </QueryClientProvider>,
  );

// The server stops counting at 10,000 (docs/16 D219): the screen must not show that as the number there are.
describe('the total of the finding list', () => {
  const bar = (total: number, more?: boolean) => wrap(<FilterBar q="" onQueryChange={vi.fn()} sort="-score" onSortChange={vi.fn()} total={total} totalMore={more} />);

  it('is shown as it is when it is exact', () => {
    bar(10_000, false);
    expect(screen.getByText('10000 findings')).toBeInTheDocument();
    expect(screen.queryByText(/More than/)).toBeNull();
  });

  it('says "more than" when the server stopped counting', () => {
    bar(10_000, true);
    expect(screen.getByText('More than 10,000 findings')).toBeInTheDocument();
  });

  const bulk = (all: boolean, more: boolean) => wrap(<BulkBar ids={['a']} all={all} total={10_000} totalMore={more} q="" onSelectAll={vi.fn()} onClear={vi.fn()} />);

  it('is not a promise when everything that matches is selected', () => {
    bulk(false, true);
    expect(screen.getByRole('button', { name: 'Select all matching, more than 10,000' })).toBeInTheDocument();
  });

  it('is not the number selected either', () => {
    bulk(true, true);
    expect(screen.getByText('All matching findings selected, more than 10,000')).toBeInTheDocument();
  });

  it('is a number when it is exact', () => {
    bulk(true, false);
    expect(screen.getByText('All 10000 matching findings selected')).toBeInTheDocument();
  });
});
