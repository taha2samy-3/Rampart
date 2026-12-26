import { PageTitle } from '@/app/PageTitle';
import { useEffect, useMemo, useState } from 'react';
import { useInfiniteQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { auditExportUrl, listAudit, qk, toProblem } from '@/api';
import type { AuditEntry } from '@/api/types';
import { Button, EmptyState, Input, ProblemMessage, Skeleton, Table, TBody, Td, Th, THead, Tr } from '@/components';
import { useAccess } from '@/app/useAccess';
import { AccessSection } from './AccessSection';
import { AssistantsSection } from './AssistantsSection';
import { LimitsSection } from './LimitsSection';
import { PeopleSection } from './PeopleSection';
import { RetentionSection } from './RetentionSection';
import { RolesSection } from './RolesSection';
import { SessionsSection, TokensSection } from './SignInsSection';
import { cn } from '@/lib/cn';

/** "PATCH /api/v1/findings/{id}" -> "PATCH findings/{id}": the route without the prefix every row repeats. */
const shortAction = (a: string) => a.replace('/api/v1/', ' ').replace('/ingest/v1/', ' ingest/').replace(/\s+/g, ' ').trim();

/** Administration: the audit log today; users, teams and access bindings follow (docs/13). */
export function AdministrationRoute() {
  const { t } = useTranslation();
  useEffect(() => {
    document.title = `${t('admin.title')} - Rampart`;
  }, [t]);
  const { can, canAnywhere } = useAccess();
  const mayReadAudit = can(undefined, 'audit.read');
  const [draft, setDraft] = useState({ actor: '', action: '' });
  const [applied, setApplied] = useState({ actor: '', action: '' });
  const q = useInfiniteQuery({
    queryKey: qk.audit(applied),
    queryFn: ({ pageParam, signal }) => listAudit({ ...applied, cursor: pageParam || undefined, signal }),
    initialPageParam: '',
    getNextPageParam: (last) => last.nextCursor || undefined,
    enabled: mayReadAudit,
    retry: false,
  });
  const rows = useMemo<AuditEntry[]>(() => q.data?.pages.flatMap((p) => p.items) ?? [], [q.data]);

  return (
    <div className="mx-auto max-w-[1143px] px-6 py-5">
      <PageTitle nav="administration">{t('admin.title')}</PageTitle>
      <section className="mt-5" aria-labelledby="audit-h">
        <h2 id="audit-h" className="text-15 font-semibold">{t('admin.auditTitle')}</h2>
        {!mayReadAudit ? (
          <p className="m-0 mt-1 text-15 text-ink-2">{t('admin.adminsOnly')}</p>
        ) : (
          <>
            <p className="m-0 mt-1 text-15 text-ink-2">{t('admin.auditIntro')}</p>
            <form
              className="mt-3 flex flex-wrap items-center gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                setApplied({ actor: draft.actor.trim(), action: draft.action.trim() });
              }}
            >
              <Input aria-label={t('admin.actorFilter')} placeholder={t('admin.actorFilter')} value={draft.actor} onChange={(e) => setDraft({ ...draft, actor: e.target.value })} className="w-[251px]" />
              <Input aria-label={t('admin.actionFilter')} placeholder={t('admin.actionFilter')} value={draft.action} onChange={(e) => setDraft({ ...draft, action: e.target.value })} className="w-[251px]" />
              <Button type="submit">{t('admin.apply')}</Button>
              <span className="ms-auto flex gap-3 text-15">
                <a href={auditExportUrl('csv', applied)} download>{t('admin.exportCsv')}</a>
                <a href={auditExportUrl('ndjson', applied)} download>{t('admin.exportNdjson')}</a>
              </span>
            </form>
            <div className="mt-3">
              {q.isPending && (
                <div aria-busy="true" aria-label={t('common.loading')}>
                  {Array.from({ length: 6 }, (_, i) => <div key={i} className="flex h-8 items-center border-b border-rule"><Skeleton className="h-3 flex-1" /></div>)}
                </div>
              )}
              {q.isError && <ProblemMessage problem={toProblem(q.error)} title={t('admin.failed')} onRetry={() => void q.refetch()} />}
              {q.data && rows.length === 0 && <EmptyState className="p-0 text-left" title={t('admin.empty')} />}
              {rows.length > 0 && (
                <div className="overflow-x-auto">
                  <Table stack aria-label={t('admin.tableLabel')} className="min-w-[777px]">
                    <colgroup><col className="w-[194px]" /><col className="w-[240px]" /><col /><col className="w-[73px]" /></colgroup>
                    <THead>
                      <tr>
                        <Th>{t('admin.when')}</Th>
                        <Th>{t('admin.actor')}</Th>
                        <Th>{t('admin.action')}</Th>
                        <Th align="end">{t('admin.result')}</Th>
                      </tr>
                    </THead>
                    <TBody>
                      {rows.map((e) => {
                        const status = e.detail?.status;
                        return (
                          <Tr key={e.id} className="h-[53px]">
                            <Td><time dateTime={e.at} title={e.at}>{new Date(e.at).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })}</time></Td>
                            <Td className="truncate">{e.actor.replace(/^user:/, '')}</Td>
                            <Td>
                              <span className="block truncate font-mono text-14" title={e.action}>{shortAction(e.action)}</span>
                              {e.resource_id && <span className="block truncate text-14 text-ink-2">{e.resource_type} {e.resource_id}</span>}
                            </Td>
                            <Td align="end" className={cn(status !== undefined && status >= 400 && 'font-semibold')}>{status ?? ''}</Td>
                          </Tr>
                        );
                      })}
                    </TBody>
                  </Table>
                </div>
              )}
              {q.hasNextPage && (
                <div className="py-3">
                  <Button onClick={() => void q.fetchNextPage()} loading={q.isFetchingNextPage}>{t('admin.more')}</Button>
                </div>
              )}
            </div>
          </>
        )}
      </section>
      {(canAnywhere('access.manage') || can(undefined, 'integrations.manage')) && <PeopleSection />}
      {canAnywhere('access.manage') && <AccessSection />}
      <RolesSection />
      <LimitsSection />
      <RetentionSection />
      <SessionsSection />
      <TokensSection />
      <AssistantsSection />
      <ApiAccessSection />
    </div>
  );
}

/**
 * How programs reach the API (moved here from the retired Integrations page, docs/50). It is guidance, not token
 * issuance: no token is made in the web application (D82), and it does not describe tokens read from a Secret (tokenSecretRef) as a
 * way in, because nothing reads them for authentication today (docs/51 step 4.2).
 */
function ApiAccessSection() {
  const { t } = useTranslation();
  return (
    <section className="mt-8" aria-labelledby="api-access-h" data-testid="api-access">
      <h2 id="api-access-h" className="text-15 font-semibold">{t('admin.apiTitle')}</h2>
      <p className="m-0 mt-1 max-w-[72ch] text-15 text-ink">{t('admin.apiNoTokens')}</p>
      <ul className="m-0 mt-2 flex max-w-[72ch] list-disc flex-col gap-1 ps-5 text-15 text-ink-2">
        <li>{t('admin.apiCi')}</li>
        <li>{t('admin.apiCli')}</li>
      </ul>
    </section>
  );
}
