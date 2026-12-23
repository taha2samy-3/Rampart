import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { listSnapshots, qk, toProblem } from '@/api';
import type { TenantSnapshotItem } from '@/api/types';
import { CountTrendPanels, ProblemMessage, Skeleton } from '@/components';

/**
 * The components of an application day by day (docs/54 W8, D221): all of them, those with a vulnerability, the outdated
 * and the direct ones, and how many are in each licence group. The rows are the daily counts, so they reach further
 * back than the SBOMs that are kept.
 */
export function ComponentsOverTime({ id, days }: { id: string; days: number }) {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.snapshots.list(id, days), queryFn: ({ signal }) => listSnapshots(id, days, signal), retry: false });
  return (
    <section className="mt-6" aria-labelledby="app-components-trend">
      <h2 id="app-components-trend" className="mb-1 text-14 font-semibold">{t('apps.components')}</h2>
      {q.isPending ? (
        <Skeleton className="h-40 w-full" />
      ) : q.isError ? (
        <ProblemMessage problem={toProblem(q.error)} title={t('apps.componentsFailed')} onRetry={() => void q.refetch()} />
      ) : q.data.items.length === 0 ? (
        <p className="m-0 text-13 text-ink-2">{t('apps.componentsEmpty')}</p>
      ) : (
        <Counts rows={[...q.data.items].reverse()} />
      )}
    </section>
  );
}

/** rows are the oldest first. */
function Counts({ rows }: { rows: TenantSnapshotItem[] }) {
  const { t } = useTranslation();
  const groups = rows[rows.length - 1]?.license_groups;
  const first = rows.find((r) => r.license_groups)?.license_groups;
  const names = Object.keys(groups ?? {}).sort((a, b) => a.localeCompare(b));
  return (
    <>
      <p className="m-0 mb-2 text-12 text-ink-2">{t('apps.componentsHelp')}</p>
      <CountTrendPanels
        label={t('apps.components')}
        days={rows.map((r) => r.snapshot_date)}
        series={[
          { key: 'all', label: t('apps.componentsAll'), values: rows.map((r) => r.components_total) },
          { key: 'vulnerable', label: t('apps.componentsVulnerable'), values: rows.map((r) => r.components_vulnerable) },
          { key: 'outdated', label: t('apps.componentsOutdated'), values: rows.map((r) => r.components_outdated) },
          { key: 'direct', label: t('apps.componentsDirect'), values: rows.map((r) => r.components_direct) },
        ]}
      />
      <h3 className="mb-1 mt-4 text-13 font-semibold">{t('apps.componentsGroups')}</h3>
      {!groups ? (
        <p className="m-0 text-13 text-ink-2">{t('apps.componentsGroupsLater')}</p>
      ) : names.length === 0 ? (
        <p className="m-0 text-13 text-ink-2">{t('apps.componentsNoGroups')}</p>
      ) : (
        <ul className="m-0 list-none border-t border-rule p-0 text-13">
          {names.map((g) => {
            const now = groups[g] ?? 0;
            const before = first?.[g];
            return (
              <li key={g} className="flex items-baseline gap-3 border-b border-rule py-1.5">
                <span className="min-w-0 flex-1 truncate" title={g}>{g}</span>
                {before !== undefined && before !== now && <span className="text-12 text-ink-2 tnum">{now > before ? `up ${now - before}` : `down ${before - now}`}</span>}
                <span className="font-semibold tnum">{now}</span>
              </li>
            );
          })}
        </ul>
      )}
    </>
  );
}
