import { useTranslation } from 'react-i18next';
import type { FeedItem, FeedTestResult } from '@/api/types';
import { Button, Spinner } from '@/components';
import { formatDateTime, sinceShort, tookShort, untilShort } from '@/lib/format';
import { cn } from '@/lib/cn';

/** What is known about the selected feed, and what can be done with it. */
export function FeedInspector({
  feed, probe, mayManage, busy, probing, retrySeconds, onSync, onTest,
}: {
  feed: FeedItem;
  probe?: FeedTestResult;
  mayManage: boolean;
  /** Any sync is running or starting: one runs at a time. */
  busy: boolean;
  probing: boolean;
  /** How soon a feed that failed is tried again. */
  retrySeconds?: number;
  onSync: (name: string) => void;
  onTest: (name: string) => void;
}) {
  const { t } = useTranslation();
  const off = !feed.enabled;

  return (
    <div className="space-y-5 p-4 text-15">
      <header>
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-16 font-semibold">{feed.display_name}</h3>
          <span className={cn(
            'text-14 font-medium',
            feed.enabled ? 'text-ink' : 'text-ink-2',
          )}>
            {feed.enabled ? t('feeds.enabled') : t('feeds.disabled')}
          </span>
        </div>
        <p className="mt-0.5 text-ink-2">{feed.description}</p>
      </header>

      <section aria-labelledby="f-source">
        <h4 id="f-source" className="font-semibold">{t('feeds.source')}</h4>
        <p className="mt-1 break-all font-mono text-14 text-ink-2">{feed.url}</p>
        {feed.is_mirror && <p className="mt-1 text-ink-2">{t('feeds.mirror')}</p>}
        {feed.license && (
          <p className="mt-1 text-14 text-ink-2">
            <span className="font-medium text-ink">{t('feeds.license')}:</span> {feed.license}
          </p>
        )}
        {feed.attribution && (
          <p className="mt-0.5 text-14 text-ink-2">
            <span className="font-medium text-ink">{t('feeds.attribution')}:</span> {feed.attribution}
          </p>
        )}
      </section>

      {(feed.ecosystems ?? []).length > 0 && (
        <section aria-labelledby="f-eco">
          <h4 id="f-eco" className="font-semibold">{t('feeds.ecosystems')}</h4>
          <ul className="m-0 mt-1 list-none p-0">
            {feed.ecosystems?.map((e) => (
              <li key={e.name} className="flex justify-between gap-3 border-b border-rule py-1">
                <span>{e.name}</span>
                <span className="text-14 text-ink-2 tnum">{e.loaded ? t('feeds.ecosystemRecords', { count: e.records, n: e.records.toLocaleString() }) : t('feeds.ecosystemMissing')}</span>
              </li>
            ))}
          </ul>
          <p className="mt-1 text-14 text-ink-2">{t('feeds.ecosystemsWhy')}</p>
        </section>
      )}

      <section aria-labelledby="f-last">
        <h4 id="f-last" className="font-semibold">{t('feeds.lastResult')}</h4>
        <p className="mt-1">{t(`feeds.status_${feed.status}`)}</p>
        <p className="text-ink-2">
          {feed.last_sync ? t('feeds.lastSyncAt', { when: formatDateTime(feed.last_sync) }) : t('feeds.neverSynced')}
          {feed.duration_ms ? ` ${t('feeds.took', { took: tookShort(feed.duration_ms) })}` : ''}
        </p>
        {feed.status === 'queued' && feed.queue_position && <p className="text-ink-2">{t('feeds.queuePlace', { n: feed.queue_position })}</p>}
        {feed.status === 'syncing' && feed.started_at && <p className="text-ink-2">{t('feeds.started', { when: sinceShort(feed.started_at) })}</p>}
        {feed.next_sync && <p className="text-ink-2">{t('feeds.nextSync', { when: untilShort(feed.next_sync) })}</p>}
        {feed.status === 'error' && feed.last_attempt && <p className="text-ink-2">{t('feeds.tried', { when: sinceShort(feed.last_attempt) })}</p>}
        {feed.status === 'error' && retrySeconds ? <p className="text-ink-2">{t('feeds.retried', { within: tookShort(retrySeconds * 1000) })}</p> : null}
        {feed.status === 'error' && feed.error && <p className="mt-1 break-words text-critical">{feed.error}</p>}
        {off && <p className="mt-1 text-ink-2">{t(feed.disabled_reason ? `feeds.off_${feed.disabled_reason}` : 'feeds.offBecause')}</p>}
      </section>

      {probe && (
        <section aria-labelledby="f-conn">
          <h4 id="f-conn" className="font-semibold">{t('feeds.colConnection')}</h4>
          <p className="mt-1">
            {probe.reachable ? t('feeds.reachable', { code: probe.status_code, ms: probe.latency_ms }) : t('feeds.notReachable', { message: probe.error || probe.message })}
          </p>
          {feed.status === 'error' && probe.reachable && <p className="mt-1 text-ink-2">{t('feeds.addressAnswers', { code: probe.status_code })}</p>}
        </section>
      )}

      {mayManage && (
        <div className="flex flex-wrap items-center gap-2">
          <Button onClick={() => onTest(feed.name)} disabled={off || probing} loading={probing}>
            {probing ? t('feeds.testing') : t('feeds.testOne')}
          </Button>
          <Button variant="primary" onClick={() => onSync(feed.name)} disabled={off || busy}>
            {feed.status === 'syncing' ? <><Spinner size={12} />{t('feeds.syncing')}</> : t('feeds.syncOne')}
          </Button>
        </div>
      )}
      {!mayManage && <p className="text-ink-2">{t('feeds.onlyAdmin')}</p>}
    </div>
  );
}
