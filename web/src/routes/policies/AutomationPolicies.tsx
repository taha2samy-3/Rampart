import { useState } from 'react';
import { useInfiniteQuery, useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import type { TFunction } from 'i18next';
import { useTranslation } from 'react-i18next';
import { listAutomationMatches, listAutomationPolicies, qk, toProblem } from '@/api';
import type { AutomationPolicyItem } from '@/api/types';
import { BAND_LABEL, BandShape, Button, ProblemMessage, Spinner, Table, TBody, Td, Th, THead, Tr } from '@/components';
import type { Band } from '@/lib/band';
import { formatDateTime } from '@/lib/format';

const OUTCOMES = ['simulated', 'applied', 'nothing_to_change', 'refused', 'error'] as const;

/** What a policy does to a finding, one sentence for each action. */
function actionLines(p: AutomationPolicyItem, t: TFunction): string[] {
  const a = p.spec.actions;
  const out: string[] = [];
  if (a.setState) {
    out.push(t('policies.automation.setState', { state: t(`state.${a.setState.state}`, { defaultValue: a.setState.state }), note: a.setState.note }));
  }
  if (a.setSeverity) out.push(t('policies.automation.setSeverity', { severity: a.setSeverity.severity, reason: a.setSeverity.reason }));
  if (a.addTags?.length) out.push(t('policies.automation.addTags', { count: a.addTags.length, tags: a.addTags.join(', ') }));
  if (a.setOwner) out.push(t('policies.automation.setOwner', { owner: a.setOwner }));
  if (a.notify) {
    const names = a.notify.connectors ?? [];
    const line = names.length > 0 ? t('policies.automation.notifyNamed', { connectors: names.join(', ') }) : t('policies.automation.notify');
    out.push(a.notify.message ? t('policies.automation.notifyMessage', { line, message: a.notify.message }) : line);
  }
  if (a.failGate) out.push(t('policies.automation.failGate', { reason: a.failGate.reason }));
  return out;
}

/** When a policy looks at a finding. The server fills in the default. */
function triggerText(p: AutomationPolicyItem, t: TFunction): string {
  return (p.spec.triggers ?? []).map((x) => t(`policies.automation.${x.replace('.', '_')}`, { defaultValue: x })).join(', ');
}

function modeText(p: AutomationPolicyItem, t: TFunction): string {
  if (!p.in_force) return t('policies.automation.notInForce');
  if (p.spec.enabled === false) return t('policies.automation.off');
  return t(p.spec.mode === 'enforce' ? 'policies.automation.enforced' : 'policies.automation.simulated');
}

/** The automation policies of the tenant and of the cluster (D228), with the findings each one matched. Read-only, as the rest of the page. */
export function AutomationPolicies() {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.automationPolicies.list(), queryFn: ({ signal }) => listAutomationPolicies(signal), staleTime: 60_000 });
  return (
    <section aria-labelledby="pol-auto">
      <h2 id="pol-auto" className="text-18 font-semibold">{t('policies.automation.title')}</h2>
      <p className="mt-1 text-15 text-ink-2">{t('policies.automation.body')}</p>
      {q.isPending && <Spinner size={16} />}
      {q.isError && <ProblemMessage problem={toProblem(q.error)} title={t('policies.loadFailed')} onRetry={() => void q.refetch()} className="mt-2" />}
      {q.data?.items.length === 0 && <p className="mt-1 text-15 text-ink-2">{t('policies.automation.empty')}</p>}
      {q.data && q.data.items.length > 0 && (
        <ul className="mt-2 divide-y divide-rule border-y border-rule text-15">
          {q.data.items.map((p) => <PolicyRow key={p.ref} policy={p} />)}
        </ul>
      )}
    </section>
  );
}

function PolicyRow({ policy: p }: { policy: AutomationPolicyItem }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const counts = OUTCOMES.filter((o) => p.results[o] > 0);
  const total = counts.reduce((n, o) => n + p.results[o], 0);
  const panel = `auto-${p.ref.replace(/[^a-zA-Z0-9-]/g, '-')}`;
  return (
    <li className="py-3">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <span>
          <span className="font-medium">{p.name}</span>
          <span className="ms-2 text-14 text-ink-2">{p.origin === 'cluster' ? t('policies.automation.cluster') : p.namespace}</span>
        </span>
        <span className="text-14 text-ink-2">{modeText(p, t)}</span>
      </div>
      {p.spec.description && <p className="mt-1 text-14 text-ink-2">{p.spec.description}</p>}
      <dl className="mt-1 grid grid-cols-[3rem_1fr] gap-x-2 gap-y-1">
        {triggerText(p, t) && (
          <>
            <dt className="text-14 text-ink-2">{t('policies.automation.runs')}</dt>
            <dd className="m-0">{triggerText(p, t)}</dd>
          </>
        )}
        <dt className="text-14 text-ink-2">{t('policies.automation.when')}</dt>
        <dd className="m-0"><code className="block whitespace-pre-wrap break-words font-mono text-14">{p.spec.condition}</code></dd>
        <dt className="text-14 text-ink-2">{t('policies.automation.then')}</dt>
        <dd className="m-0">{actionLines(p, t).map((line) => <span key={line} className="block break-words">{line}</span>)}</dd>
      </dl>
      {p.error && <p role="alert" className="mt-1 text-14 text-critical">{p.error}</p>}
      <div className="mt-1 flex flex-wrap items-baseline gap-x-4 gap-y-1 text-14">
        {total === 0 ? (
          <span className="text-ink-2">{t('policies.automation.noMatch')}</span>
        ) : (
          <>
            {counts.map((o) => <span key={o}>{t(`policies.automation.count_${o}`, { count: p.results[o] })}</span>)}
            {p.results.last_match_at && <span className="text-ink-2">{t('policies.automation.last', { at: formatDateTime(p.results.last_match_at) })}</span>}
            <Button variant="ghost" aria-expanded={open} aria-controls={panel} onClick={() => setOpen(!open)}>
              {t(open ? 'policies.automation.hide' : 'policies.automation.show', { name: p.name })}
            </Button>
          </>
        )}
      </div>
      {open && <div id={panel}><Matches policy={p} /></div>}
    </li>
  );
}

function Matches({ policy }: { policy: AutomationPolicyItem }) {
  const { t } = useTranslation();
  const q = useInfiniteQuery({
    queryKey: qk.automationPolicies.matches(policy.ref),
    queryFn: ({ pageParam, signal }) => listAutomationMatches({ policy: policy.ref, cursor: pageParam || undefined, signal }),
    initialPageParam: '',
    getNextPageParam: (last) => last.nextCursor || undefined,
  });
  if (q.isPending) return <Spinner size={16} />;
  if (q.isError) return <ProblemMessage problem={toProblem(q.error)} title={t('policies.automation.matchesFailed')} onRetry={() => void q.refetch()} className="mt-2" />;
  const rows = q.data.pages.flatMap((p) => p.items);
  return (
    <div className="mt-2 overflow-x-auto">
      <Table stack aria-label={t('policies.automation.matchesLabel', { name: policy.name })} className="min-w-[640px]">
        <colgroup><col /><col className="w-[114px]" /><col className="w-[206px]" /><col className="w-[160px]" /></colgroup>
        <THead>
          <tr>
            <Th>{t('policies.automation.colFinding')}</Th>
            <Th>{t('policies.automation.colSeverity')}</Th>
            <Th>{t('policies.automation.colOutcome')}</Th>
            <Th>{t('policies.automation.colWhen')}</Th>
          </tr>
        </THead>
        <TBody>
          {rows.map((m) => (
            <Tr key={m.finding_id}>
              <Td className="whitespace-normal py-1.5">
                <Link to="/findings/$id" params={{ id: m.finding_id }} className="block break-words">{m.title}</Link>
                {m.application && <span className="block truncate text-14 text-ink-2">{m.application}</span>}
              </Td>
              <Td>
                <span className="flex items-center gap-1.5">
                  <BandShape band={m.severity as Band} />
                  {BAND_LABEL[m.severity as Band]}
                </span>
              </Td>
              <Td className="whitespace-normal py-1.5">
                {t(`policies.automation.outcome_${m.outcome}`, { defaultValue: m.outcome })}
                {m.detail && <span className="block break-words text-14 text-ink-2">{m.detail}</span>}
              </Td>
              <Td className="text-14 text-ink-2">{formatDateTime(m.matched_at)}</Td>
            </Tr>
          ))}
        </TBody>
      </Table>
      {q.hasNextPage && (
        <Button variant="ghost" className="mt-1" disabled={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>{t('policies.automation.more')}</Button>
      )}
    </div>
  );
}
