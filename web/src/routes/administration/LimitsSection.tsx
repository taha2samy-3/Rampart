import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { getLimits, qk, toProblem } from '@/api';
import { ProblemMessage, Skeleton } from '@/components';
import { cn } from '@/lib/cn';
import { formatBytes } from '@/lib/format';

/** What the tenant may upload, and how much of this hour is used (docs/16 D233). They are set in files, so nothing is edited here. */
export function LimitsSection() {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.limits(), queryFn: ({ signal }) => getLimits(signal), retry: false });
  const by = (who: string) => t(who === 'tenant' ? 'limits.byTenant' : 'limits.byPlatform');
  const up = q.data?.uploads_per_hour;
  const full = up !== undefined && up.used >= up.limit;
  return (
    <section className="mt-8" aria-labelledby="limits-h">
      <h2 id="limits-h" className="text-13 font-semibold">{t('limits.title')}</h2>
      <p className="m-0 mt-1 max-w-[72ch] text-13 text-ink-2">{t('limits.intro')}</p>
      {q.isPending && <div className="mt-3" aria-busy="true" aria-label={t('common.loading')}><Skeleton className="h-16 max-w-[520px]" /></div>}
      {q.isError && <div className="mt-3"><ProblemMessage problem={toProblem(q.error)} title={t('limits.failed')} onRetry={() => void q.refetch()} /></div>}
      {q.data && up && (
        <dl className="m-0 mt-3 grid max-w-[640px] grid-cols-[minmax(0,200px)_1fr] gap-x-6 gap-y-3 text-13">
          <dt className="text-ink-2">{t('limits.uploads')}</dt>
          <dd className="m-0">
            <div className="tnum">{t('limits.used', { used: up.used.toLocaleString(), limit: up.limit.toLocaleString() })}</div>
            <div
              role="meter"
              aria-label={t('limits.uploads')}
              aria-valuemin={0}
              aria-valuemax={up.limit}
              aria-valuenow={up.used}
              className="mt-1.5 h-2 w-full max-w-[280px] bg-[color-mix(in_srgb,var(--rule)_45%,transparent)]"
            >
              <div className={cn('h-full', full ? 'bg-critical' : 'bg-accent')} style={{ inlineSize: `${Math.min(100, (up.used / up.limit) * 100)}%` }} />
            </div>
            <div className="mt-1 text-12 text-ink-2">{by(up.set_by)}</div>
            {full && <div className="mt-1 text-12">{t('limits.full', { when: new Date(up.resets_at).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }) })}</div>}
          </dd>
          <dt className="text-ink-2">{t('limits.report')}</dt>
          <dd className="m-0">
            <div className="tnum">{formatBytes(q.data.report_bytes.limit)}</div>
            <div className="text-12 text-ink-2">{by(q.data.report_bytes.set_by)}</div>
          </dd>
          <dt className="text-ink-2">{t('limits.requests')}</dt>
          <dd className="m-0">
            <div className="tnum">{t('limits.perSecond', { n: q.data.requests_per_second })}</div>
            <div className="text-12 text-ink-2">{by('platform')}</div>
          </dd>
        </dl>
      )}
    </section>
  );
}
