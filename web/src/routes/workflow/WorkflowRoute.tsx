import { PageTitle } from '@/app/PageTitle';
import { useEffect, useId, useState } from 'react';
import { useMutation, useQueries, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { confirmHeldClose, decideAcceptance, discardHeldClose, getFinding, getRun, listAcceptances, listHeldCloses, listProofs, proofHref, qk, toProblem, uploadProof } from '@/api';
import type { AcceptanceStatus, HeldClose, RiskAcceptance } from '@/api/types';
import { Button, EmptyState, PaneLoading, ProblemMessage, Select, SidePane, Skeleton, Table, TBody, Td, Th, THead, Tr, useToast } from '@/components';
import { useSession } from '@/app/session';
import { useAccess } from '@/app/useAccess';
import { GroupsView } from './GroupsView';
import { WorkflowTabs } from './WorkflowTabs';
import { cn } from '@/lib/cn';
import { actorName, absoluteDate, formatBytes } from '@/lib/format';

// What a narrow list leaves out; the details of a row say all of it.
const HIDE_NARROW = '@max-[731px]/list:hidden';
const HIDE_NARROWER = '@max-[594px]/list:hidden';

export interface WorkflowSearch {
  tab?: 'acceptances' | 'held_closes' | 'groups';
  sel?: string;
  status?: AcceptanceStatus;
  run_id?: string;
}
const STATUSES: (AcceptanceStatus | '')[] = ['', 'pending', 'approved', 'rejected', 'expired', 'revoked'];

/** Risk acceptances, held mass-closes, and finding groups (docs/13, docs/21 Section 3.2 & Section 6.1). */
export function WorkflowRoute({ search }: { search: WorkflowSearch }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const tab = search.tab ?? 'acceptances';

  useEffect(() => {
    const title = tab === 'held_closes' ? t('acceptance.tabHeldCloses') : tab === 'groups' ? t('campaign.tab') : t('acceptance.workflow');
    document.title = `${title} - Rampart`;
  }, [t, tab]);

  const set = (patch: Partial<WorkflowSearch>) => void navigate({ to: '/workflow', search: (p: Record<string, unknown>) => ({ ...p, ...patch }), replace: true });

  return (
    <div className="flex h-full min-h-0 flex-col">
      <PageTitle nav="workflow" className="border-b border-rule px-4 py-2">{t('nav.workflow')}</PageTitle>
      <div className="min-h-0 flex-1">
        {tab === 'held_closes' ? <HeldClosesView search={search} set={set} />
          : tab === 'groups' ? <GroupsView search={search} set={set} />
          : <AcceptancesView search={search} set={set} />}
      </div>
    </div>
  );
}

function AcceptancesView({ search, set }: { search: WorkflowSearch; set: (patch: Partial<WorkflowSearch>) => void }) {
  const { t } = useTranslation();
  const status = search.status ?? '';
  const q = useQuery({ queryKey: qk.acceptances.list(status), queryFn: ({ signal }) => listAcceptances(status, signal) });
  const rows = q.data ?? [];
  const selected = rows.find((r) => r.id === search.sel);

  let list: React.ReactNode;
  if (q.isPending) {
    list = (
      <div className="flex-1" aria-busy="true" aria-label={t('common.loading')}>
        {Array.from({ length: 5 }, (_, i) => (
          <div key={i} className="flex h-[53px] items-center gap-3 border-b border-rule px-3"><Skeleton className="h-3 flex-1" /></div>
        ))}
      </div>
    );
  } else if (q.isError) {
    list = <div className="p-4"><ProblemMessage problem={toProblem(q.error)} title={t('acceptance.loadFailed')} onRetry={() => void q.refetch()} /></div>;
  } else if (rows.length === 0) {
    list = <EmptyState title={t('acceptance.emptyTitle')}>{t('acceptance.emptyBody')}</EmptyState>;
  } else {
    const tabbable = selected?.id ?? rows[0]?.id;
    list = (
      <div className="min-h-0 flex-1 overflow-auto">
        <Table role="grid" aria-label={t('acceptance.tableLabel')} aria-rowcount={rows.length}>
          <colgroup><col /><col className="w-[183px]" /><col className={cn('w-[160px]', HIDE_NARROW)} /><col className={cn('w-[126px]', HIDE_NARROWER)} /></colgroup>
          <THead className="sticky top-0 z-10">
            <tr role="row">
              <Th>{t('acceptance.colWhy')}</Th>
              <Th>{t('acceptance.colStatus')}</Th>
              <Th className={HIDE_NARROW}>{t('acceptance.colFindings')}</Th>
              <Th align="end" className={HIDE_NARROWER}>{t('acceptance.colUntil')}</Th>
            </tr>
          </THead>
          <TBody>
            {rows.map((r, i) => (
              <Tr
                key={r.id}
                data-row-id={r.id}
                aria-rowindex={i + 2}
                selected={r.id === selected?.id}
                tabIndex={r.id === tabbable ? 0 : -1}
                onClick={() => set({ sel: r.id })}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    set({ sel: r.id });
                    return;
                  }
                  const ids = rows.map((row) => row.id);
                  const next = e.key === 'ArrowDown' ? Math.min(ids.length - 1, i + 1)
                    : e.key === 'ArrowUp' ? Math.max(0, i - 1)
                      : e.key === 'Home' ? 0
                        : e.key === 'End' ? ids.length - 1
                          : -1;
                  if (next < 0) return;
                  e.preventDefault();
                  const nextId = ids[next];
                  if (nextId) e.currentTarget.parentElement?.querySelector<HTMLElement>(`[data-row-id="${CSS.escape(nextId)}"]`)?.focus();
                }}
                className="h-[53px] cursor-default align-middle focus-visible:outline-offset-[-2px]"
              >
                <Td className={cn('py-0', r.id === selected?.id && 'shadow-[inset_3px_0_0_var(--accent)]')}>
                  <span className="block truncate font-medium">{r.justification}</span>
                  <span className="block truncate text-13 leading-4 text-ink-2">
                    {actorName(r.owner)}
                    {r.exception_ref && `, ${t('acceptance.fromException', { ref: r.exception_ref })}`}
                  </span>
                </Td>
                <Td>{t(`acceptance.status.${r.status}`)}</Td>
                <Td className={cn('text-ink-2', HIDE_NARROW)}>{t('acceptance.covers', { count: (r.finding_ids ?? []).length })}</Td>
                <Td align="end" className={cn('text-ink-2', HIDE_NARROWER)} title={absoluteDate(r.expires_at)}>{absoluteDate(r.expires_at)}</Td>
              </Tr>
            ))}
          </TBody>
        </Table>
      </div>
    );
  }

  return (
    <div className="flex h-full min-h-0 flex-col tablet:flex-row">
      <section aria-label={t('acceptance.list')} className="@container/list flex min-h-0 min-w-0 flex-1 basis-3/5 flex-col tablet:basis-auto">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-rule px-3 py-2">
          <WorkflowTabs tab="acceptances" set={set} />
          <Select
            className="ms-auto w-[229px]"
            label={t('acceptance.filter')}
            value={status}
            onValueChange={(v) => set({ status: (v || undefined) as AcceptanceStatus | undefined, sel: undefined })}
            options={STATUSES.map((s) => ({ value: s, label: t(`acceptance.filters.${s}`) }))}
          />
        </div>
        {list}
      </section>
      {search.sel && (
        <SidePane label={t('acceptance.detail')} rowId={search.sel} onClose={() => set({ sel: undefined })}>
          {selected ? <Detail key={selected.id} ra={selected} /> : q.isPending ? <PaneLoading /> : <EmptyState title={t('acceptance.missingTitle')}>{t('acceptance.missing')}</EmptyState>}
        </SidePane>
      )}
    </div>
  );
}

function HeldClosesView({ search, set }: { search: WorkflowSearch; set: (patch: Partial<WorkflowSearch>) => void }) {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.heldCloses.list(), queryFn: ({ signal }) => listHeldCloses('', signal) });
  const rows = q.data ?? [];
  const selected = rows.find((r) => r.id === search.sel || (search.run_id && r.ingest_run_id === search.run_id));

  let list: React.ReactNode;
  if (q.isPending) {
    list = (
      <div className="flex-1" aria-busy="true" aria-label={t('common.loading')}>
        {Array.from({ length: 5 }, (_, i) => (
          <div key={i} className="flex h-[53px] items-center gap-3 border-b border-rule px-3"><Skeleton className="h-3 flex-1" /></div>
        ))}
      </div>
    );
  } else if (q.isError) {
    list = <div className="p-4"><ProblemMessage problem={toProblem(q.error)} title={t('heldClose.loadFailed')} onRetry={() => void q.refetch()} /></div>;
  } else if (rows.length === 0) {
    list = <EmptyState title={t('heldClose.emptyTitle')}>{t('heldClose.emptyBody')}</EmptyState>;
  } else {
    const tabbable = selected?.id ?? rows[0]?.id;
    list = (
      <div className="min-h-0 flex-1 overflow-auto">
        <Table role="grid" aria-label={t('heldClose.table')} aria-rowcount={rows.length}>
          <colgroup><col /><col className="w-[183px]" /><col className={cn('w-[137px]', HIDE_NARROWER)} /><col className={cn('w-[137px]', HIDE_NARROWER)} /></colgroup>
          <THead className="sticky top-0 z-10">
            <tr role="row">
              <Th>{t('heldClose.colScan')}</Th>
              <Th>{t('heldClose.colStatus')}</Th>
              <Th className={HIDE_NARROWER}>{t('heldClose.colFindings')}</Th>
              <Th align="end" className={HIDE_NARROWER}>{t('heldClose.colDate')}</Th>
            </tr>
          </THead>
          <TBody>
            {rows.map((r, i) => {
              return (
                <Tr
                  key={r.id}
                  data-row-id={r.id}
                  aria-rowindex={i + 2}
                  selected={r.id === selected?.id}
                  tabIndex={r.id === tabbable ? 0 : -1}
                  onClick={() => set({ sel: r.id, run_id: undefined })}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      set({ sel: r.id, run_id: undefined });
                      return;
                    }
                    const ids = rows.map((row) => row.id);
                    const next = e.key === 'ArrowDown' ? Math.min(ids.length - 1, i + 1)
                      : e.key === 'ArrowUp' ? Math.max(0, i - 1)
                        : e.key === 'Home' ? 0
                          : e.key === 'End' ? ids.length - 1
                            : -1;
                    if (next < 0) return;
                    e.preventDefault();
                    const nextId = ids[next];
                    if (nextId) e.currentTarget.parentElement?.querySelector<HTMLElement>(`[data-row-id="${CSS.escape(nextId)}"]`)?.focus();
                  }}
                  className="h-[53px] cursor-default align-middle focus-visible:outline-offset-[-2px]"
                >
                  <Td className={cn('py-0', r.id === selected?.id && 'shadow-[inset_3px_0_0_var(--accent)]')}>
                    <span className="block truncate font-medium">{t('heldClose.scan', { scanner: r.scope.scanner_family, track: r.scope.track })}</span>
                    <span className="block truncate font-mono text-13 text-ink-2">{r.ingest_run_id.slice(0, 8)}</span>
                  </Td>
                  <Td>
                    <span className={r.decision ? 'text-ink-2' : undefined}>{t(`heldClose.status.${r.decision || 'pending'}`)}</span>
                  </Td>
                  <Td className={cn('text-ink-2', HIDE_NARROWER)}>{t('heldClose.toClose', { count: (r.finding_ids ?? []).length })}</Td>
                  <Td align="end" className={cn('text-ink-2', HIDE_NARROWER)} title={absoluteDate(r.created_at)}>{absoluteDate(r.created_at)}</Td>
                </Tr>
              );
            })}
          </TBody>
        </Table>
      </div>
    );
  }

  return (
    <div className="flex h-full min-h-0 flex-col tablet:flex-row">
      <section aria-label={t('acceptance.tabHeldCloses')} className="@container/list flex min-h-0 min-w-0 flex-1 basis-3/5 flex-col tablet:basis-auto">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-rule px-3 py-2">
          <WorkflowTabs tab="held_closes" set={set} />
        </div>
        {list}
      </section>
      {(search.sel || search.run_id) && (
        <SidePane label={t('heldClose.detail')} rowId={selected?.id ?? ''} onClose={() => set({ sel: undefined, run_id: undefined })}>
          {selected ? <HeldCloseDetail key={selected.id} hc={selected} /> : q.isPending ? <PaneLoading /> : <EmptyState title={t('heldClose.missingTitle')}>{t('heldClose.missing')}</EmptyState>}
        </SidePane>
      )}
    </div>
  );
}

const SAMPLE = 5;

function HeldCloseDetail({ hc }: { hc: HeldClose }) {
  const { t } = useTranslation();
  const toast = useToast();
  const qc = useQueryClient();
  const { can } = useAccess();
  const ids = hc.finding_ids ?? [];
  // Who decides needs to see what would be closed, not its ids.
  const sample = useQueries({ queries: ids.slice(0, SAMPLE).map((id) => ({ queryKey: qk.findings.one(id), queryFn: ({ signal }: { signal: AbortSignal }) => getFinding(id, signal), retry: false })) });
  const run = useQuery({ queryKey: qk.runs.one(hc.ingest_run_id), queryFn: ({ signal }) => getRun(hc.ingest_run_id, signal), retry: false });

  const mutation = useMutation({
    mutationFn: (action: 'confirm' | 'discard') => (action === 'confirm' ? confirmHeldClose(hc.id) : discardHeldClose(hc.id)),
    onSuccess: (data) => {
      void qc.invalidateQueries({ queryKey: qk.heldCloses.all() });
      void qc.invalidateQueries({ queryKey: qk.findings.all() });
      toast.info(data.decision === 'confirmed' ? t('heldClose.confirmed', { count: 'closed' in data ? data.closed : 0 }) : t('heldClose.discarded'));
    },
  });

  return (
    <article aria-label={t('heldClose.detail')} className="px-4 py-3">
      <h2 className="display text-18 leading-snug [overflow-wrap:anywhere]">{t('heldClose.title', { count: ids.length, scanner: hc.scope.scanner_family })}</h2>
      <p className="mt-1 text-15 text-ink-2">
        {hc.decision
          ? t('heldClose.decided', { status: t(`heldClose.status.${hc.decision}`), who: (hc.decided_by ?? '').replace(/^user:/, ''), date: absoluteDate(hc.decided_at) })
          : t('heldClose.waits')}
      </p>

      {!hc.decision && (run.isPending ? (
        <p className="m-0 mt-3 text-15 text-ink-2">{t('common.loading')}</p>
      ) : run.isError ? (
        <ProblemMessage className="mt-3" problem={toProblem(run.error)} onRetry={() => void run.refetch()} />
      ) : can(run.data?.application_id, 'closes.decide') ? (
        <div className="mt-3 flex flex-wrap gap-2">
          <Button variant="primary" loading={mutation.isPending} onClick={() => mutation.mutate('confirm')}>{t('heldClose.confirm')}</Button>
          <Button loading={mutation.isPending} onClick={() => mutation.mutate('discard')}>{t('heldClose.discard')}</Button>
        </div>
      ) : (
        <p className="m-0 mt-3 text-15 text-ink-2">{t('heldClose.needsRole')}</p>
      ))}
      {mutation.isError && <ProblemMessage className="mt-3" problem={toProblem(mutation.error)} title={t('heldClose.failed')} />}

      <dl className="m-0 mt-4 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-15">
        {run.data?.application_id && (
          <><dt className="text-ink-2">{t('heldClose.application')}</dt><dd className="m-0"><Link to="/applications/$id" params={{ id: run.data.application_id }}>{t('ingestion.openApplication')}</Link></dd></>
        )}
        <dt className="text-ink-2">{t('heldClose.run')}</dt>
        <dd className="m-0"><Link to="/ingestion" search={{ sel: hc.ingest_run_id }} className="font-mono text-14">{hc.ingest_run_id.slice(0, 8)}</Link></dd>
        <dt className="text-ink-2">{t('heldClose.track')}</dt><dd className="m-0 [overflow-wrap:anywhere]">{hc.scope.track}</dd>
        <dt className="text-ink-2">{t('heldClose.colDate')}</dt><dd className="m-0">{absoluteDate(hc.created_at)}</dd>
      </dl>

      <section className="mt-5" aria-labelledby="held-findings">
        <h3 id="held-findings" className="m-0 mb-1 text-15 font-semibold">{t('heldClose.findings')}</h3>
        <ul className="m-0 list-none p-0 text-15">
          {sample.map((q, i) => (
            <li key={ids[i]} className="border-b border-rule py-1.5 [overflow-wrap:anywhere]">
              <Link to="/findings/$id" params={{ id: ids[i] ?? '' }}>{q.data?.finding.title || ids[i]}</Link>
            </li>
          ))}
        </ul>
        {ids.length > SAMPLE && <p className="m-0 mt-1 text-14 text-ink-2">{t('heldClose.more', { count: ids.length - SAMPLE })}</p>}
      </section>
    </article>
  );
}

function Detail({ ra }: { ra: RiskAcceptance }) {
  const { t } = useTranslation();
  const { session } = useSession();
  const toast = useToast();
  const qc = useQueryClient();
  const [asking, setAsking] = useState<'reject' | 'revoke' | null>(null);
  const [note, setNote] = useState('');
  const noteId = useId();
  const me = session.user.email;
  const { can, canAnywhere } = useAccess();
  // The server checks the application of every finding; the screen offers it to someone who can decide somewhere. An exception also takes
  // findings that are still to come, so it needs the role on the whole tenant (D231).
  const mayDecide = ra.exception_ref ? can(undefined, 'acceptances.decide') : canAnywhere('acceptances.decide');
  const isMe = (who: string) => !!me && who.replace(/^user:/, '').toLowerCase() === me.toLowerCase();
  const own = isMe(ra.requester);
  const mine = own || isMe(ra.owner);

  const mutation = useMutation({
    mutationFn: (action: 'approve' | 'reject' | 'revoke') => decideAcceptance(ra.id, action, note.trim() || undefined).then(() => action),
    onSuccess: (action) => {
      void qc.invalidateQueries({ queryKey: qk.acceptances.all() });
      void qc.invalidateQueries({ queryKey: qk.findings.all() });
      toast.info(t(`acceptance.done.${action}`));
      setAsking(null);
      setNote('');
    },
  });
  const problem = mutation.isError ? toProblem(mutation.error) : null;
  const pending = ra.status === 'pending';
  const live = ra.status === 'approved' || pending;
  const canApprove = pending && mayDecide && !own;
  const canRevoke = live && (mayDecide || mine);

  return (
    <article aria-label={t('acceptance.detail')} className="px-4 py-3">
      <h2 className="display text-18 leading-snug [overflow-wrap:anywhere]">{ra.justification}</h2>
      <p className="mt-1 text-15 text-ink-2">{t(`acceptance.status.${ra.status}`)}. {t('acceptance.covers', { count: (ra.finding_ids ?? []).length })}.</p>

      <dl className="m-0 mt-4 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-15">
        <dt className="text-ink-2">{t('acceptance.owner')}</dt><dd className="m-0">{actorName(ra.owner)}</dd>
        <dt className="text-ink-2">{t('acceptance.requestedBy')}</dt><dd className="m-0">{actorName(ra.requester)}</dd>
        {ra.approver && (<><dt className="text-ink-2">{t('acceptance.approvedBy')}</dt><dd className="m-0">{actorName(ra.approver)}</dd></>)}
        <dt className="text-ink-2">{t('acceptance.expires')}</dt><dd className="m-0">{absoluteDate(ra.expires_at)}</dd>
        {ra.impact_statement && (<><dt className="text-ink-2">{t('acceptance.impact')}</dt><dd className="m-0">{ra.impact_statement}</dd></>)}
        {ra.decision_note && (<><dt className="text-ink-2">{t('acceptance.note')}</dt><dd className="m-0">{ra.decision_note}</dd></>)}
      </dl>
      <p className="mt-3 text-15 text-ink-2">{t(`acceptance.endsAction.${ra.on_expiry}`)}</p>
      {ra.exception_ref && (
        <p className="mt-2 text-15">
          {t(pending ? 'acceptance.exceptionPending' : 'acceptance.exception', { ref: ra.exception_ref })} <Link to="/policies">{t('acceptance.exceptionLink')}</Link>
        </p>
      )}
      {(ra.finding_ids ?? []).length > 0 && (
        <p className="mt-2 text-15"><Link to="/findings" search={{ q: `acceptance:${ra.id}` }}>{t('acceptance.showFindings')}</Link></p>
      )}
      {pending && own && <p className="mt-2 text-15">{t('acceptance.ownRequest')}</p>}

      {asking && (
        <div className="mt-4 flex flex-col gap-1">
          <label htmlFor={noteId} className="text-15 font-medium">{asking === 'reject' ? t('acceptance.reasonLabel') : t('acceptance.revokeReason')}</label>
          <textarea id={noteId} rows={3} value={note} onChange={(e) => setNote(e.target.value)} className="w-full resize-y rounded-ctl border border-rule bg-surface px-2.5 py-1.5 text-15 text-ink" />
          {asking === 'reject' && <p className="m-0 text-14 text-ink-2">{t('acceptance.reasonHelp')}</p>}
        </div>
      )}
      {problem && <ProblemMessage className="mt-3" problem={problem} title={t('acceptance.decisionFailed')} />}

      <Proofs id={ra.id} canAdd={live && (mayDecide || mine)} />

      <div className="mt-4 flex flex-wrap gap-2">
        {!asking && canApprove && <Button variant="primary" loading={mutation.isPending} onClick={() => mutation.mutate('approve')}>{t('acceptance.approve')}</Button>}
        {!asking && canApprove && <Button onClick={() => setAsking('reject')}>{t('acceptance.reject')}</Button>}
        {!asking && canRevoke && <Button onClick={() => setAsking('revoke')}>{pending ? t('acceptance.withdraw') : t('acceptance.revoke')}</Button>}
        {asking && (
          <>
            <Button variant="primary" loading={mutation.isPending} disabled={asking === 'reject' && note.trim() === ''} onClick={() => mutation.mutate(asking)}>
              {asking === 'reject' ? t('acceptance.confirmReject') : t('acceptance.confirmRevoke')}
            </Button>
            <Button onClick={() => { setAsking(null); setNote(''); }}>{t('acceptance.cancel')}</Button>
          </>
        )}
      </div>
    </article>
  );
}

/** Files that support the decision (docs/16 D60): listed for everyone who can read it, added by its people. */
function Proofs({ id, canAdd }: { id: string; canAdd: boolean }) {
  const { t } = useTranslation();
  const toast = useToast();
  const qc = useQueryClient();
  const inputId = useId();
  const list = useQuery({ queryKey: qk.acceptances.proofs(id), queryFn: ({ signal }) => listProofs(id, signal) });
  const upload = useMutation({
    mutationFn: (file: File) => uploadProof(id, file),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: qk.acceptances.proofs(id) });
      toast.info(t('proofs.done'));
    },
  });
  const problem = upload.isError ? toProblem(upload.error) : null;
  const items = list.data ?? [];
  return (
    <section className="mt-4" aria-labelledby={`${inputId}-h`}>
      <h3 id={`${inputId}-h`} className="m-0 mb-1 text-15 font-semibold">{t('proofs.title')}</h3>
      {list.isPending && <p className="m-0 text-15 text-ink-2">{t('common.loading')}</p>}
      {list.isError && (
        <ProblemMessage
          problem={toProblem(list.error)}
          title={t('proofs.loadFailed', { defaultValue: 'Supporting files could not be loaded' })}
          onRetry={() => void list.refetch()}
        />
      )}
      {list.isSuccess && items.length === 0 && <p className="m-0 text-15 text-ink-2">{t('proofs.empty')}</p>}
      {items.length > 0 && (
        <ul className="m-0 list-none p-0 text-15">
          {items.map((p) => (
            <li key={p.id} className="border-b border-rule py-1.5">
              <a href={proofHref(id, p.id)} download={p.name} className="[overflow-wrap:anywhere]">{p.name}</a>
              <span className="block text-14 text-ink-2">
                {t('proofs.by', { size: formatBytes(p.size_bytes), who: p.uploaded_by.replace(/^user:/, ''), when: absoluteDate(p.uploaded_at) })}
              </span>
            </li>
          ))}
        </ul>
      )}
      {canAdd && (
        <div className="mt-2 flex flex-col gap-1">
          <label htmlFor={inputId} className="text-15 font-medium">{t('proofs.add')}</label>
          <input
            id={inputId}
            type="file"
            accept=".pdf,.png,.jpg,.jpeg,.txt,.md,.eml"
            disabled={upload.isPending}
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) upload.mutate(f);
              e.target.value = '';
            }}
            className="text-15 file:me-2 file:rounded-ctl file:border file:border-rule file:bg-surface file:px-2.5 file:py-1 file:text-15 file:text-ink"
          />
          <p className="m-0 text-14 text-ink-2">{upload.isPending ? t('proofs.uploading') : t('proofs.help')}</p>
        </div>
      )}
      {problem && <ProblemMessage className="mt-2" problem={problem} title={t('proofs.failed')} />}
    </section>
  );
}
