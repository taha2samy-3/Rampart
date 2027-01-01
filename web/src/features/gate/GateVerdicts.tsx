import { Fragment, useId, useState } from 'react';
import { useInfiniteQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { listGateVerdicts, qk, toProblem } from '@/api';
import type { GateBlocking, GateOutcome, GateVerdict } from '@/api/types';
import { BAND_LABEL, BandShape, Button, CommandLine, EmptyState, ProblemMessage, Select, Spinner, Table, TBody, Td, Th, THead, Tr } from '@/components';
import { IconCheck, IconChevronDown, IconHistory, IconWarning, IconX } from '@/components/icons';
import { toBand } from '@/lib/band';
import { absoluteDateTime, shortId, sinceShort } from '@/lib/format';
import { externalURL } from '@/lib/nav';
import { toolName } from '@/lib/tools';
import { useNow } from '@/lib/useNow';
import { cn } from '@/lib/cn';

const OUTCOMES: GateOutcome[] = ['passed', 'blocked', 'run_failed', 'not_read', 'timed_out'];

/** What the CI gate answered for the builds of one application, or of all of them (D266). */
export function GateVerdicts({ application }: { application?: string }) {
  const { t } = useTranslation();
  const [outcome, setOutcome] = useState('');
  const [open, setOpen] = useState<string>();
  const now = useNow(30_000);
  const q = useInfiniteQuery({
    queryKey: qk.gateVerdicts.list(application ?? '', outcome),
    queryFn: ({ pageParam, signal }) => listGateVerdicts({ application, outcome, cursor: pageParam || undefined, signal }),
    initialPageParam: '',
    getNextPageParam: (last) => last.nextCursor || undefined,
    retry: (n, err) => toProblem(err).status >= 500 && n < 1,
  });
  const rows = q.data?.pages.flatMap((p) => p.items) ?? [];
  const all = !application;

  let body: React.ReactNode;
  if (q.isPending) body = <div className="py-10"><Spinner /></div>;
  else if (q.isError && rows.length === 0) body = <ProblemMessage problem={toProblem(q.error)} title={t('gate.loadFailed')} onRetry={() => void q.refetch()} />;
  else if (rows.length === 0 && outcome) body = <p role="status" className="m-0 py-6 text-ink-2">{t('gate.noneOf', { outcome: t(`gate.outcome.${outcome}`) })}</p>;
  else if (rows.length === 0) {
    body = <EmptyState title={t('gate.emptyTitle')} action={<CommandLine command="rampart gate --expect semgrep,trivy --fail-on high" />}>{t('gate.emptyBody')}</EmptyState>;
  } else {
    body = (
      <>
        <Table stack aria-label={t('gate.table')} className="mt-2 min-w-[46rem] max-sm:min-w-0">
          <THead>
            <tr>
              <Th className={all ? 'w-[30%]' : 'w-[36%]'}>{t('gate.colBuild')}</Th>
              <Th className="w-[17%]">{t('gate.colResult')}</Th>
              <Th>{t('gate.colWhy')}</Th>
              {all && <Th className="w-[17%]">{t('gate.colApplication')}</Th>}
              <Th align="end" className="w-[12%]">{t('gate.colAsked')}</Th>
            </tr>
          </THead>
          <TBody>
            {rows.map((v) => <Verdict key={v.id} v={v} all={all} now={now} open={open === v.id} onToggle={() => setOpen(open === v.id ? undefined : v.id)} />)}
          </TBody>
        </Table>
        <div className="py-3 text-14 text-ink-2" aria-live="polite">
          {q.isFetchNextPageError ? (
            <ProblemMessage problem={toProblem(q.error)} title={t('gate.loadFailed')} onRetry={() => void q.fetchNextPage()} />
          ) : q.hasNextPage ? (
            <Button onClick={() => void q.fetchNextPage()} disabled={q.isFetchingNextPage}>{t(q.isFetchingNextPage ? 'gate.loadingMore' : 'gate.loadMore')}</Button>
          ) : (
            t('gate.end')
          )}
        </div>
      </>
    );
  }
  return (
    <section aria-label={t('gate.title')}>
      <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-2">
        <p className="m-0 max-w-[76ch] text-15 text-ink-2">{t('gate.about')}</p>
        <Select label={t('gate.filter')} value={outcome} onValueChange={(v) => { setOutcome(v); setOpen(undefined); }}
          options={[{ value: '', label: t('gate.all') }, ...OUTCOMES.map((o) => ({ value: o, label: t(`gate.outcome.${o}`) }))]} />
      </div>
      {body}
    </section>
  );
}

function Outcome({ of }: { of: GateOutcome }) {
  const { t } = useTranslation();
  const [Icon, colour] = of === 'passed' ? [IconCheck, 'text-resolved'] : of === 'blocked' ? [IconX, 'text-critical'] : of === 'timed_out' ? [IconHistory, 'text-high'] : [IconWarning, 'text-high'];
  return <span className="flex items-center gap-1.5 font-medium"><Icon width={16} height={16} className={cn('shrink-0', colour)} />{t(`gate.outcome.${of}`)}</span>;
}

/** The reason in one line. The pipeline's own words are in the details. */
function why(t: TFunction, v: GateVerdict): string {
  switch (v.outcome) {
    case 'passed': return v.new > 0 ? t('gate.whyBelow', { count: v.new, level: levelName(v.fail_on) }) : t('gate.whyClean');
    case 'blocked': return t('gate.whyBlocked', { count: v.blocking_count });
    case 'run_failed': return t('gate.whyFailed');
    case 'timed_out': return t('gate.whyLate');
    default: return t('gate.whyUnread');
  }
}

const levelName = (s: string) => BAND_LABEL[toBand(s)].toLowerCase();

function Verdict({ v, all, now, open, onToggle }: { v: GateVerdict; all: boolean; now: number; open: boolean; onToggle: () => void }) {
  const { t } = useTranslation();
  const id = useId();
  const commit = v.commit ? v.commit.slice(0, 7) : v.image_digest?.replace(/^sha256:/, '').slice(0, 12);
  return (
    <Fragment>
      <Tr className={cn(open && 'border-b-0 bg-chrome')}>
        <Td className="py-1.5 align-top whitespace-normal">
          <button type="button" aria-expanded={open} aria-controls={open ? id : undefined} onClick={onToggle} className="flex w-full min-w-0 cursor-pointer items-start gap-1.5 text-start">
            <IconChevronDown width={16} height={16} className={cn('mt-0.5 shrink-0 text-ink-2', !open && '-rotate-90')} />
            <span className="min-w-0">
              <span className="block break-words font-medium">{v.branch ? branchName(t, v.branch) : v.repository || t(v.commit ? 'gate.commit' : 'gate.image')} <span className="font-mono text-14 font-normal text-ink-2">{commit}</span></span>
              {v.branch && v.repository && <span className="block truncate text-14 text-ink-2">{v.repository}</span>}
            </span>
          </button>
        </Td>
        <Td className="py-1.5 align-top"><Outcome of={v.outcome} /></Td>
        <Td className="py-1.5 align-top whitespace-normal">{why(t, v)}</Td>
        {all && <Td className="py-1.5 align-top whitespace-normal">{v.applications.length === 0 ? <span className="text-ink-2">{t('gate.noApplication')}</span> : <Applications v={v} />}</Td>}
        <Td align="end" className="py-1.5 align-top text-ink-2"><time dateTime={v.asked_at} title={absoluteDateTime(v.asked_at)}>{sinceShort(v.asked_at, now)}</time></Td>
      </Tr>
      {open && (
        <tr id={id} className="border-b border-rule bg-chrome"><td colSpan={all ? 5 : 4} className="px-3 pt-1 pb-4 ps-8 max-sm:ps-3"><Details v={v} /></td></tr>
      )}
    </Fragment>
  );
}

const Applications = ({ v }: { v: GateVerdict }) => v.applications.map((a, i) => (
  <Fragment key={a.id}>{i > 0 && ', '}<Link to="/applications/$id" params={{ id: a.id }} search={{ tab: 'builds' }} className="text-accent hover:underline">{a.name}</Link></Fragment>
));

/** "refs/pull/7/merge" reads "Pull request 7", as people call it. */
function branchName(t: TFunction, ref: string): string {
  const pr = /^(?:refs\/)?(?:pull|merge-requests)\/(\d+)\//.exec(ref);
  return pr ? t('gate.pullRequest', { number: pr[1] }) : ref.replace(/^refs\/(?:heads|tags)\//, '');
}

function Details({ v }: { v: GateVerdict }) {
  const { t } = useTranslation();
  const pipeline = externalURL(v.pipeline_url);
  // A pass has nothing to add, and "timeout" repeats the result.
  const reasons = v.outcome === 'passed' || v.outcome === 'blocked' ? [] : v.reasons.filter((r) => r !== 'timeout');
  return (
    <div className="text-15">
      {reasons.length > 0 && <ul className="m-0 mb-3 list-none p-0">{reasons.map((r) => <li key={r} className="break-words">{r}</li>)}</ul>}
      {v.blocking.length > 0 && (
        <>
          <h3 className="m-0 text-15 font-semibold">{t('gate.blocking')}</h3>
          <ul className="m-0 mb-3 list-none p-0">{v.blocking.map((b) => <Blocking key={b.key + b.run} b={b} />)}</ul>
          {v.blocking_count > v.blocking.length && <p className="m-0 mb-3 text-ink-2">{t('gate.blockingMore', { shown: v.blocking.length, count: v.blocking_count })}</p>}
        </>
      )}
      <dl className="m-0 grid grid-cols-[max-content_minmax(0,1fr)] gap-x-5 gap-y-1 max-sm:grid-cols-1 max-sm:gap-y-0">
        <Fact name={t('gate.rule')}>{v.fail_on === 'critical' ? t('gate.ruleCritical') : t('gate.ruleText', { level: levelName(v.fail_on) })}</Fact>
        <Fact name={t('gate.found')}>{t('gate.foundText', { new: v.new, fixed: v.fixed, existing: v.existing })}</Fact>
        <Fact name={t('gate.expected')}>{v.expected.map((x) => toolName(x)).join(', ')}</Fact>
        {v.runs.length > 0 && (
          <Fact name={t('gate.runs')}>
            {v.runs.map((r, i) => <Fragment key={r}>{i > 0 && ', '}<Link to="/ingestion" search={{ sel: r }} className="font-mono text-14 text-accent hover:underline">{shortId(r)}</Link></Fragment>)}
          </Fact>
        )}
        {(v.commit || v.image_digest) && <Fact name={t(v.commit ? 'gate.commit' : 'gate.image')}><span className="font-mono text-14 break-all">{v.commit || v.image_digest}</span></Fact>}
        {pipeline && <Fact name={t('gate.pipeline')}><a href={pipeline} target="_blank" rel="noopener noreferrer" className="break-all">{pipeline}</a></Fact>}
        <Fact name={t('gate.asked')}>{v.asked > 1 ? t('gate.askedTimes', { count: v.asked, first: absoluteDateTime(v.created_at), last: absoluteDateTime(v.asked_at) }) : absoluteDateTime(v.asked_at)}</Fact>
      </dl>
    </div>
  );
}

function Fact({ name, children }: { name: string; children: React.ReactNode }) {
  return <><dt className="text-ink-2 max-sm:mt-1.5">{name}</dt><dd className="m-0 min-w-0">{children}</dd></>;
}

function Blocking({ b }: { b: GateBlocking }) {
  const { t } = useTranslation();
  const band = toBand(b.severity);
  const title = b.title || t('gate.untitled', { key: b.key.slice(0, 12) });
  return (
    <li className="border-b border-rule py-1.5 last:border-b-0">
      <div className="flex items-start gap-2">
        <span className="mt-1 shrink-0"><BandShape band={band} label /></span>
        <div className="min-w-0">
          {b.finding_id
            ? <Link to="/findings/$id" params={{ id: b.finding_id }} className="font-medium break-words text-accent hover:underline">{title}</Link>
            : <span className="font-medium break-words">{title}</span>}
          {b.path && <span className="block font-mono text-14 break-all text-ink-2">{b.path}</span>}
          {b.policy && <span className="block text-14 text-ink-2">{t('gate.policy')} <Link to="/policies" className="text-accent hover:underline">{b.policy}</Link>{b.reason ? `: ${b.reason}` : ''}</span>}
        </div>
      </div>
    </li>
  );
}
