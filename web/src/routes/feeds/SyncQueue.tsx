import { useTranslation } from 'react-i18next';
import { Spinner } from '@/components';
import type { FeedItem } from '@/api/types';
import { absoluteDateTime, sinceShort, tookShort, untilShort } from '@/lib/format';

/** The feeds that wait, the next one first. A server that does not number them has them in the order of the list. */
export const waiting = (items: FeedItem[]) =>
  items.filter((f) => f.status === 'queued').sort((a, b) => (a.queue_position ?? Infinity) - (b.queue_position ?? Infinity));

const newest = (items: FeedItem[]) =>
  items.filter((f) => f.last_attempt ?? f.last_sync).sort((a, b) => ((a.last_attempt ?? a.last_sync)! < (b.last_attempt ?? b.last_sync)! ? 1 : -1))[0];

/**
 * What the sync is doing. While a round runs: the feed being read, since when, and the ones behind it in their order, each
 * with the time it took last. Between rounds: which feed was read last, and which one is due first.
 */
export function SyncQueue({ items, now }: { items: FeedItem[]; now: number }) {
  const { t } = useTranslation();
  const running = items.filter((f) => f.status === 'syncing');
  const queue = waiting(items);

  if (running.length === 0 && queue.length === 0) {
    const last = newest(items);
    if (!last) return null;
    const at = (last.last_attempt ?? last.last_sync)!;
    const due = items.filter((f) => f.next_sync).sort((a, b) => (a.next_sync! < b.next_sync! ? -1 : 1))[0];
    return (
      <p className="mt-3 max-w-[80ch] text-15">
        {t('feeds.queueIdle')}{' '}
        <span title={absoluteDateTime(at)}>{t(last.status === 'error' ? 'feeds.queueLastFailed' : 'feeds.queueLast', { name: last.display_name, when: sinceShort(at, now) })}</span>{' '}
        {due && <span title={absoluteDateTime(due.next_sync)}>{t('feeds.queueDue', { name: due.display_name, when: untilShort(due.next_sync, now) })}</span>}
      </p>
    );
  }

  return (
    <section aria-labelledby="feed-queue" className="mt-4 border border-rule bg-chrome px-4 py-3 text-15">
      <h2 id="feed-queue" className="m-0 text-15 font-semibold">{t('feeds.queueTitle')}</h2>
      <p role="status" className="m-0 mt-1.5 flex items-start gap-2">
        <span className="mt-1 shrink-0"><Spinner size={14} /></span>
        <span>
          {running.length === 0 ? t('feeds.queuedBanner') : t('feeds.syncingBanner', { names: running.map((f) => f.display_name).join(', ') })}
          {running[0]?.started_at && <span title={absoluteDateTime(running[0].started_at)}> {t('feeds.queueStarted', { when: sinceShort(running[0].started_at, now) })}</span>}
          {running[0]?.duration_ms ? ` ${t('feeds.queueTook', { took: tookShort(running[0].duration_ms) })}` : ''}
        </span>
      </p>
      {running[0]?.progress && <Progress of={running[0].progress} />}
      {queue.length > 0 && (
        <>
          <p className="m-0 mt-2.5 text-ink-2">{t('feeds.waitingCount', { count: queue.length })}</p>
          <ol aria-label={t('feeds.queueTitle')} className="m-0 mt-1 flex list-none flex-wrap gap-x-5 gap-y-1 p-0">
            {queue.map((f, i) => (
              <li key={f.name} className="flex items-baseline gap-1.5">
                <span className="tabular-nums text-ink-2">{i + 1}</span>
                <span className="font-medium">{f.display_name}</span>
                {f.duration_ms ? <span className="whitespace-nowrap text-14 text-ink-2">{tookShort(f.duration_ms)}</span> : null}
              </li>
            ))}
          </ol>
          {queue.some((f) => f.duration_ms) && <p className="m-0 mt-1.5 text-14 text-ink-2">{t('feeds.queueTimes')}</p>}
        </>
      )}
      <p className="m-0 mt-2 text-14 text-ink-2">{t('feeds.queueEnds')}</p>
    </section>
  );
}

/** Which part of a feed is read, of how many, and how many records so far: a large feed takes a while, and that is not "stuck". */
function Progress({ of }: { of: NonNullable<FeedItem['progress']> }) {
  const { t } = useTranslation();
  const records = of.records ?? 0;
  return (
    <p className="m-0 mt-1 ps-[22px] tabular-nums text-ink-2">
      {of.part && `${t('feeds.progressPart', { part: of.part, number: of.number, parts: of.parts })} `}
      {of.total ? t('feeds.progressTotal', { read: records.toLocaleString(), total: of.total.toLocaleString() }) : records > 0 && t('feeds.progressRecords', { count: records, read: records.toLocaleString() })}
    </p>
  );
}
