import { useQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { listExceptions, qk, toProblem } from '@/api';
import type { ExceptionItem } from '@/api/types';
import { ProblemMessage, Spinner } from '@/components';
import { absoluteDate } from '@/lib/format';

/** The exceptions of the tenant (D231), with what became of each. Read-only: the resource changes one, and the Workflow page decides on it. */
export function Exceptions() {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.exceptions.list(), queryFn: ({ signal }) => listExceptions(signal), staleTime: 60_000 });
  return (
    <section aria-labelledby="pol-exc">
      <h2 id="pol-exc" className="text-16 font-semibold">{t('policies.exceptions.title')}</h2>
      <p className="mt-1 text-13 text-ink-2">{t('policies.exceptions.body')}</p>
      {q.isPending && <Spinner size={16} />}
      {q.isError && <ProblemMessage problem={toProblem(q.error)} title={t('policies.exceptions.loadFailed')} onRetry={() => void q.refetch()} className="mt-2" />}
      {q.data?.items.length === 0 && <p className="mt-1 text-13 text-ink-2">{t('policies.exceptions.empty')}</p>}
      {q.data && q.data.items.length > 0 && (
        <ul className="mt-2 divide-y divide-rule border-y border-rule text-13">
          {q.data.items.map((e) => <ExceptionRow key={e.ref} exception={e} />)}
        </ul>
      )}
    </section>
  );
}

function ExceptionRow({ exception: e }: { exception: ExceptionItem }) {
  const { t } = useTranslation();
  const date = absoluteDate(e.spec.expiresAt);
  const approved = e.status === 'approved';
  const who = e.approver?.replace(/^user:/, '');
  const count = approved ? e.held : e.findings;
  return (
    <li className="py-3">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <span>
          <span className="font-medium">{e.name}</span>
          <span className="ms-2 text-12 text-ink-2">{e.namespace}</span>
        </span>
        <span className="text-12 text-ink-2">
          {approved ? t('policies.exceptions.until', { date }) : t(`policies.exceptions.status.${e.status}`, { defaultValue: e.status })}
        </span>
      </div>
      <dl className="mt-1 grid grid-cols-[3rem_1fr] gap-x-2 gap-y-1">
        <dt className="text-12 text-ink-2">{t('policies.exceptions.if')}</dt>
        <dd className="m-0"><code className="block whitespace-pre-wrap break-words font-mono text-12">{e.spec.condition}</code></dd>
        <dt className="text-12 text-ink-2">{t('policies.exceptions.why')}</dt>
        <dd className="m-0 break-words">{e.spec.justification}</dd>
        <dt className="text-12 text-ink-2">{t('policies.exceptions.owner')}</dt>
        <dd className="m-0 break-words">{e.spec.owner}</dd>
        <dt className="text-12 text-ink-2">{t('policies.exceptions.ends')}</dt>
        <dd className="m-0">{t(e.spec.onExpiry === 'notify_only' ? 'policies.exceptions.endsNotify' : 'policies.exceptions.endsReactivate', { date })}</dd>
      </dl>
      {e.problem && <p role="alert" className="mt-1 text-12 text-critical">{e.problem}</p>}
      {e.error && <p role="alert" className="mt-1 text-12 text-critical">{e.error}</p>}
      {e.acceptance_id && (
        <div className="mt-1 flex flex-wrap items-baseline gap-x-4 gap-y-1 text-12">
          {approved && <span>{t('policies.exceptions.held', { count, max: e.spec.maxFindings })}</span>}
          {e.status === 'pending' && <span>{t('policies.exceptions.would', { count })}</span>}
          {who && <span className="text-ink-2">{t(e.decision_note ? 'policies.exceptions.decidedByNote' : 'policies.exceptions.decidedBy', { who, note: e.decision_note })}</span>}
          {count > 0 && <Link to="/findings" search={{ q: `acceptance:${e.acceptance_id}` }}>{t('policies.exceptions.show', { name: e.name })}</Link>}
          <Link to="/workflow" search={{ sel: e.acceptance_id }}>{t('policies.exceptions.decision', { name: e.name })}</Link>
        </div>
      )}
    </li>
  );
}
