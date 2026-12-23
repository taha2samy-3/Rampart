import { useEffect } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { getScoring, listComponentPolicies, qk, toProblem } from '@/api';
import { ProblemMessage, Spinner } from '@/components';
import { AutomationPolicies } from './AutomationPolicies';
import { DedupPolicies } from './DedupPolicies';
import { Exceptions } from './Exceptions';
import { BaseAndBands, FactorsTable, SlaMatrix } from '@/routes/about/ScoringTables';

/**
 * The policies in force: how a finding is scored and how long it may stay open, read from the server (the tenant's own policy, else the default
 * one). Read-only: a policy is changed through its resource (RiskPolicy, SLAPolicy, or the rampart-policies chart), and the page says so. It shows
 * no number of its own: an earlier version drew a hard-coded table that was not the policy in force (docs/34 item 18).
 */
export function PoliciesRoute() {
  const { t } = useTranslation();
  useEffect(() => {
    document.title = `${t('nav.policies')} - Rampart`;
  }, [t]);
  const q = useQuery({ queryKey: qk.scoring(), queryFn: ({ signal }) => getScoring(signal), staleTime: 60_000 });
  const cp = useQuery({ queryKey: qk.componentPolicies.list(), queryFn: ({ signal }) => listComponentPolicies(signal), staleTime: 60_000 });

  return (
    <div className="flex h-full min-h-0 flex-col overflow-auto px-6 py-5">
      <header className="max-w-[80ch]">
        <h1 className="display text-20 font-semibold">{t('nav.policies')}</h1>
        <p className="mt-1 text-13 text-ink-2">{t('policies.subtitle')}</p>
      </header>

      {q.isPending && <div className="flex h-40 items-center justify-center" aria-busy="true"><Spinner size={24} /></div>}
      {q.isError && <ProblemMessage problem={toProblem(q.error)} title={t('policies.loadFailed')} onRetry={() => void q.refetch()} className="mt-4" />}
      {q.data && (
        <div className="mt-5 max-w-3xl space-y-8">
          <section aria-labelledby="pol-which">
            <h2 id="pol-which" className="text-16 font-semibold">{t('policies.whichTitle')}</h2>
            <p className="mt-1 text-13 text-ink-2">{t(q.data.customised ? 'about.policyCustom' : 'about.policyBuiltin')}</p>
            <p className="mt-1 text-13 text-ink-2">{t('policies.changeVia')}</p>
          </section>

          <section aria-labelledby="pol-sla">
            <h2 id="pol-sla" className="text-16 font-semibold">{t('about.slaTitle')}</h2>
            <p className="mb-2 mt-1 text-13 text-ink-2">{t('about.slaBody')}</p>
            <SlaMatrix scoring={q.data} />
          </section>

          <section aria-labelledby="pol-risk">
            <h2 id="pol-risk" className="text-16 font-semibold">{t('policies.riskTitle')}</h2>
            <div className="mt-2"><BaseAndBands scoring={q.data} /></div>
            <div className="mt-4"><FactorsTable factors={q.data.risk.factors} /></div>
          </section>

          <AutomationPolicies />

          <Exceptions />

          <DedupPolicies />

          <section aria-labelledby="pol-comp">
            <h2 id="pol-comp" className="text-16 font-semibold">{t('policies.componentPoliciesTitle')}</h2>
            <p className="mt-1 text-13 text-ink-2">{t('policies.componentPoliciesBody')}</p>
            {cp.isPending && <Spinner size={16} />}
            {cp.isError && <ProblemMessage problem={toProblem(cp.error)} title={t('policies.loadFailed')} onRetry={() => void cp.refetch()} className="mt-2" />}
            {cp.data?.items.length === 0 && <p className="mt-1 text-13 text-ink-2">{t('policies.componentPoliciesEmpty')}</p>}
            {cp.data && cp.data.items.length > 0 && (
              <ul className="mt-2 divide-y divide-rule border-y border-rule text-13">
                {cp.data.items.map((p) => {
                  const key = p.namespace ? `${p.namespace}/${p.name}` : p.name;
                  return (
                    <li key={`${p.origin}:${key}`} className="py-3">
                      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
                        <span>
                          <span className="font-medium">{p.name}</span>
                          <span className="ms-2 text-12 text-ink-2">{p.origin === 'cluster' ? 'Cluster' : p.namespace || 'Tenant'}</span>
                        </span>
                        <span className="text-12 text-ink-2">
                          {p.spec.enabled === false
                            ? t('policies.componentPolicyOff')
                            : p.spec.mode === 'enforce'
                              ? t('policies.componentPolicyEnforce', { severity: p.spec.severity ?? 'medium' })
                              : t('policies.componentPolicyAudit')}
                        </span>
                      </div>
                      {p.spec.description && <p className="mt-1 text-12 text-ink-2">{p.spec.description}</p>}
                      <code className="mt-1 block whitespace-pre-wrap break-words font-mono text-12">{p.spec.condition}</code>
                      {p.error && <p role="alert" className="mt-1 text-12 text-critical">{p.error}</p>}
                      <Link to="/findings" search={{ q: `scanner:"policy:${key}"` }} className="mt-1 inline-block text-12">
                        {t('policies.componentPolicyFindings', { name: p.name })}
                      </Link>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
