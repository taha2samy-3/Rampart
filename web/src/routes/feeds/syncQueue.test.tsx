import { render, screen, within } from '@testing-library/react';
import { axe } from 'vitest-axe';
import { describe, expect, it } from 'vitest';
import type { FeedItem } from '@/api/types';
import { tookShort, untilShort } from '@/lib/format';
import '@/lib/i18n';
import { SyncQueue } from './SyncQueue';

const NOW = Date.parse('2026-12-25T10:00:00Z');
const at = (min: number) => new Date(NOW + min * 60_000).toISOString();
const feed = (name: string, over: Partial<FeedItem> = {}): FeedItem => ({
  name, display_name: name.toUpperCase(), category: '', description: '', url: '', is_mirror: false, enabled: true, status: 'success', records: 1, ...over,
});

describe('the sync queue', () => {
  it('says what runs, since when, and the order of the others by their place, not by the list', async () => {
    const { container } = render(<SyncQueue now={NOW} items={[
      feed('kev', { status: 'success', last_sync: at(-1) }),
      feed('nvd', { status: 'queued', queue_position: 3, duration_ms: 41 * 60_000 }),
      feed('osv', { status: 'syncing', started_at: at(-12), duration_ms: 9 * 60_000 }),
      feed('epss', { status: 'queued', queue_position: 1 }),
      feed('euvd', { status: 'queued', queue_position: 2 }),
    ]} />);
    expect(screen.getByRole('status')).toHaveTextContent('Syncing OSV. It started 12 min ago. Last time it took 9 min.');
    expect(screen.getByText('3 more are waiting their turn, in this order:')).toBeInTheDocument();
    const list = within(screen.getByRole('list', { name: 'Sync queue' })).getAllByRole('listitem').map((li) => li.textContent);
    expect(list).toEqual(['1EPSS', '2EUVD', '3NVD41 min']);
    expect(await axe(container)).toHaveNoViolations();
  });

  it('says how far a large feed is', async () => {
    const osv = (progress: FeedItem['progress']) => <SyncQueue now={NOW} items={[feed('osv', { status: 'syncing', started_at: at(-12), progress })]} />;
    const { container, rerender } = render(osv({ part: 'Wolfi', number: 6, parts: 8, records: 120000 }));
    expect(screen.getByText(/Reading Wolfi/)).toHaveTextContent('Reading Wolfi, 6 of 8. 120,000 records so far.');
    expect(await axe(container)).toHaveNoViolations();
    rerender(osv({ part: 'npm', number: 1, parts: 8 }));
    expect(screen.getByText(/Reading npm/)).toHaveTextContent(/^Reading npm, 1 of 8\.$/);
    rerender(osv({ records: 4000, total: 453875 }));
    expect(screen.getByText('4,000 of 453,875 records.')).toBeInTheDocument();
    rerender(osv(undefined));
    expect(screen.queryByText(/records|Reading/)).toBeNull();
  });

  it('keeps the order of the list when the server gives no place, and says that a round is starting', () => {
    render(<SyncQueue now={NOW} items={[feed('kev', { status: 'queued' }), feed('nvd', { status: 'queued' })]} />);
    expect(screen.getByRole('status')).toHaveTextContent('The sync is starting');
    expect(within(screen.getByRole('list')).getAllByRole('listitem').map((li) => li.textContent)).toEqual(['1KEV', '2NVD']);
    expect(screen.queryByText(/The time beside a feed/)).toBeNull();
  });

  it('between rounds, says which was the last and which is due first', () => {
    render(<SyncQueue now={NOW} items={[
      feed('kev', { last_sync: at(-300), last_attempt: at(-300), next_sync: at(60) }),
      feed('nvd', { last_sync: at(-120), last_attempt: at(-120), next_sync: at(240) }),
    ]} />);
    expect(screen.getByText(/No sync is running/)).toHaveTextContent('No sync is running. The last one was NVD, 2 h ago. The next one due is KEV, in 1 h.');
    expect(screen.queryByRole('status')).toBeNull();
  });

  it('does not call a failure a success', () => {
    render(<SyncQueue now={NOW} items={[feed('kev', { status: 'error', last_sync: at(-900), last_attempt: at(-5) })]} />);
    expect(screen.getByText(/No sync is running/)).toHaveTextContent('The last one was KEV, 5 min ago, and it failed.');
  });

  it('says nothing when nothing has ever run', () => {
    const { container } = render(<SyncQueue now={NOW} items={[feed('kev', { status: 'idle' })]} />);
    expect(container).toBeEmptyDOMElement();
  });
});

describe('times of a sync', () => {
  it('tells how long it took', () => {
    expect([200, 12_400, 41 * 60_000, 60 * 60_000, 65 * 60_000].map(tookShort)).toEqual(['under 1 s', '12 s', '41 min', '1 h', '1 h 5 min']);
  });
  it('tells how soon it is', () => {
    expect([-5, 12, 180, 60 * 50].map((m) => untilShort(at(m), NOW))).toEqual(['now', 'in 12 min', 'in 3 h', 'in 2 days']);
    expect(untilShort(undefined, NOW)).toBe('');
  });
});
