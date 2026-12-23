import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import type { TFunction } from 'i18next';
import { useTranslation } from 'react-i18next';
import { listDedupPolicies, qk, toProblem } from '@/api';
import type { DedupPolicyItem } from '@/api/types';
import { ProblemMessage, Spinner } from '@/components';

/** What a policy compares. Without categories the server compares packages only. */
function compares(p: DedupPolicyItem, t: TFunction): string[] {
  const cats = p.cross_tool.categories?.length ? p.cross_tool.categories : ['sca'];
  return cats.map((c) => t(`policies.dedup.${c}`, { defaultValue: c }));
}

/** The dedup policies of the tenant and of the cluster (D237): one issue for what several tools report. Read-only, as the rest of the page. */
export function DedupPolicies() {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.dedupPolicies.list(), queryFn: ({ signal }) => listDedupPolicies(signal), staleTime: 60_000 });
  return (
    <section aria-labelledby="pol-dedup">
      <h2 id="pol-dedup" className="text-16 font-semibold">{t('policies.dedup.title')}</h2>
      <p className="mt-1 text-13 text-ink-2">{t('policies.dedup.body')}</p>
      {q.isPending && <Spinner size={16} />}
      {q.isError && <ProblemMessage problem={toProblem(q.error)} title={t('policies.loadFailed')} onRetry={() => void q.refetch()} className="mt-2" />}
      {q.data?.items.length === 0 && <p className="mt-1 text-13 text-ink-2">{t('policies.dedup.empty')}</p>}
      {q.data && q.data.items.length > 0 && (
        <ul className="mt-2 divide-y divide-rule border-y border-rule text-13">
          {q.data.items.map((p) => (
            <li key={p.ref} className="py-3">
              <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
                <span className="min-w-0 break-words">
                  <span className="font-medium">{p.name}</span>
                  <span className="ms-2 text-12 text-ink-2">{p.origin === 'cluster' ? t('policies.automation.cluster') : p.namespace}</span>
                </span>
                <span className="text-12 text-ink-2">{t(p.error && !p.decides ? 'policies.automation.notInForce' : !p.decides ? 'policies.dedup.notUsed' : p.cross_tool.enabled ? 'policies.dedup.on' : 'policies.automation.off')}</span>
              </div>
              {p.cross_tool.enabled && compares(p, t).map((line) => <p key={line} className="m-0 mt-1">{line}</p>)}
              {p.error && <p role="alert" className="mt-1 text-12 text-critical">{p.error}</p>}
            </li>
          ))}
        </ul>
      )}
      {q.data && q.data.set_aside > 0 && (
        <p className="mt-2 text-13">
          {t('policies.dedup.setAside', { count: q.data.set_aside })}{' '}
          <Link to="/findings" search={{ q: 'state:duplicate' }}>{t('policies.dedup.show')}</Link>
        </p>
      )}
    </section>
  );
}
