import { useId, useState, type ReactNode } from 'react';
import { useMutation, useQuery, useQueryClient, type UseQueryResult } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { getApplicationCatalogInfo, getApplicationCodeowners, getApplicationOwnership, qk, toProblem, updateApplicationOwnership } from '@/api';
import type { ApplicationPage, CatalogInfo, Codeowners, Ownership } from '@/api/types';
import { useAccess } from '@/app/useAccess';
import { Button, ProblemMessage, Skeleton, Table, TBody, Td, Th, THead, Tr, useToast } from '@/components';
import { TeamInput } from '@/features/triage/TeamInput';
import { absoluteDateTime } from '@/lib/format';

/** The open states, as the counts of the application page have them. */
const OPEN = 'state:open,under_investigation,affected';

/**
 * Who answers for the application: who gets its findings (D264), its team, who is paged, the owners its CODEOWNERS file gives to each path (D186),
 * and its Backstage entity (D193). CI sends both files; the page shows how Rampart reads them.
 */
export function ApplicationOwnershipSection({ app }: { app: ApplicationPage }) {
  const { t } = useTranslation();
  const catalog = useQuery({ queryKey: qk.applications.catalogInfo(app.id), queryFn: ({ signal }) => getApplicationCatalogInfo(app.id, signal), retry: false });
  const owners = useQuery({ queryKey: qk.applications.codeowners(app.id), queryFn: ({ signal }) => getApplicationCodeowners(app.id, signal), retry: false });
  const assign = useQuery({ queryKey: qk.applications.ownership(app.id), queryFn: ({ signal }) => getApplicationOwnership(app.id, signal), retry: false });
  const { can } = useAccess();
  return (
    <div className="space-y-8">
      <section aria-labelledby="own-assign">
        <h2 id="own-assign" className="text-16 font-semibold">{t('ownership.assign')}</h2>
        <Loaded q={assign} title={t('ownership.assignFailed')}>
          {(o) => (can(app.id, 'applications.edit') ? <AssignForm key={app.id} o={o} id={app.id} /> : <AssignText o={o} />)}
        </Loaded>
      </section>
      <section aria-labelledby="own-team">
        <h2 id="own-team" className="text-16 font-semibold">{t('ownership.team')}</h2>
        <Loaded q={catalog} title={t('ownership.catalogFailed')}>{(c) => <Team c={c} slug={app.slug} />}</Loaded>
      </section>
      <section aria-labelledby="own-codeowners">
        <h2 id="own-codeowners" className="text-16 font-semibold">{t('ownership.codeowners')}</h2>
        <p className="m-0 mt-1 max-w-[72ch] text-15 text-ink-2">{t('ownership.codeownersIntro')}</p>
        <Loaded q={owners} title={t('ownership.codeownersFailed')}>{(o) => <Rules o={o} id={app.id} />}</Loaded>
      </section>
      <section aria-labelledby="own-backstage">
        <h2 id="own-backstage" className="text-16 font-semibold">{t('ownership.backstage')}</h2>
        <Loaded q={catalog} title={t('ownership.catalogFailed')}>{(c) => <Entity c={c} id={app.id} />}</Loaded>
      </section>
    </div>
  );
}

function Loaded<T>({ q, title, children }: { q: UseQueryResult<T>; title: string; children: (data: T) => ReactNode }) {
  if (q.isPending) return <Skeleton className="mt-2 h-10 w-full max-w-[72ch]" />;
  if (q.isError) return <div className="mt-2"><ProblemMessage problem={toProblem(q.error)} title={title} onRetry={() => void q.refetch()} /></div>;
  return <>{children(q.data)}</>;
}

function AssignText({ o }: { o: Ownership }) {
  const { t } = useTranslation();
  return (
    <p className="m-0 mt-2 max-w-[72ch] text-15">
      {t(o.from_codeowners ? 'ownership.fileOn' : 'ownership.fileOff')}{' '}
      <span className="text-ink-2">{t(o.from_codeowners ? 'ownership.fromFileOn' : 'ownership.fromFileOff')} {t('ownership.manualStays')}</span>
    </p>
  );
}

function AssignForm({ o, id }: { o: Ownership; id: string }) {
  const { t } = useTranslation();
  const toast = useToast();
  const qc = useQueryClient();
  const [fromFile, setFromFile] = useState(o.from_codeowners);
  const [team, setTeam] = useState(o.assigned_team);
  const ids = { file: useId(), team: useId() };
  const body = {
    ...(fromFile !== o.from_codeowners && { from_codeowners: fromFile }),
    ...(team.trim() !== o.assigned_team && { assigned_team: team.trim() }),
  };
  const save = useMutation({
    mutationFn: () => updateApplicationOwnership(id, body),
    onSuccess: (r) => {
      toast.info(t('ownership.saved', { count: r.applied?.changed ?? 0 }));
      qc.setQueryData(qk.applications.ownership(id), r);
      void qc.invalidateQueries({ queryKey: qk.applications.catalogInfo(id) });
      void qc.invalidateQueries({ queryKey: qk.findings.all() });
      void qc.invalidateQueries({ queryKey: qk.teams() });
    },
  });
  return (
    <form
      className="mt-2 flex max-w-[72ch] flex-col gap-3 text-15"
      onSubmit={(e) => {
        e.preventDefault();
        if (Object.keys(body).length > 0) save.mutate();
      }}
    >
      <div>
        <label className="flex w-fit cursor-pointer items-center gap-2 py-1 font-medium">
          <input type="checkbox" className="size-4 accent-[var(--accent)]" aria-describedby={ids.file} checked={fromFile} onChange={(e) => setFromFile(e.target.checked)} />
          {t('ownership.fromFile')}
        </label>
        <p id={ids.file} className="m-0 text-ink-2">{t(fromFile ? 'ownership.fromFileOn' : 'ownership.fromFileOff')} {t('ownership.manualStays')}</p>
      </div>
      <div className="flex max-w-[40ch] flex-col gap-1">
        <label htmlFor={ids.team} className="font-medium">{t('ownership.setTeam')}</label>
        <TeamInput id={ids.team} value={team} onChange={setTeam} describedBy={`${ids.team}-help`} />
        <p id={`${ids.team}-help`} className="m-0 text-14 text-ink-2">{t('ownership.setTeamHelp')}</p>
      </div>
      {save.isError && <ProblemMessage problem={toProblem(save.error)} title={t('ownership.saveFailed')} />}
      <div className="flex flex-wrap items-center gap-3">
        <Button type="submit" variant="primary" loading={save.isPending} disabled={Object.keys(body).length === 0}>
          {save.isPending ? t('ownership.saving') : t('ownership.save')}
        </Button>
        {o.updated_at && o.updated_by && (
          <span className="text-14 text-ink-2">{t('ownership.changedBy', { by: o.updated_by.replace(/^user:/, ''), at: absoluteDateTime(o.updated_at) })}</span>
        )}
      </div>
    </form>
  );
}

function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="m-0 mt-2 grid max-w-[72ch] grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-1.5 text-15">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-ink-2">{k}</dt>
          <dd className="m-0 [overflow-wrap:anywhere]">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

function Team({ c, slug }: { c: CatalogInfo; slug: string }) {
  const { t } = useTranslation();
  const labels = Object.entries(c.labels ?? {});
  const none = <span className="text-ink-2">{t('ownership.notSet')}</span>;
  return (
    <>
      <Facts
        rows={[
          [
            t('ownership.teamName'),
            c.team ? (
              <>
                <span className="font-medium">{c.team}</span>{' '}
                <span className="text-ink-2">{t(c.team_source === 'manual' ? 'ownership.fromManual' : c.team_source === 'backstage' ? 'ownership.fromBackstage' : 'ownership.fromResource')}</span>
              </>
            ) : none,
          ],
          [t('ownership.onCall'), c.on_call || none],
          ...(labels.length > 0 ? [[t('ownership.labels'), <span key="l" className="font-mono text-14">{labels.map(([k, v]) => `${k}=${v}`).join(', ')}</span>] as [string, ReactNode]] : []),
        ]}
      />
      <p className="m-0 mt-2 max-w-[72ch] text-15 text-ink-2">
        {t('ownership.teamHow')}{' '}
        <Link to="/findings" search={{ q: `app:${slug} owner:none ${OPEN}` }} className="text-accent underline">{t('ownership.noOwner')}</Link>
        {', '}
        <Link to="/findings" search={{ q: `app:${slug} team:none ${OPEN}` }} className="text-accent underline">{t('ownership.noTeam')}</Link>
      </p>
    </>
  );
}

/** Who sent a file and when, with the file itself for whoever wants to read it. */
function Sent({ by, at, content }: { by?: string; at?: string; content: string }) {
  const { t } = useTranslation();
  return (
    <div className="mt-2 text-14 text-ink-2">
      {at && <p className="m-0">{by ? t('ownership.sentBy', { by: by.replace(/^user:/, ''), at: absoluteDateTime(at) }) : t('ownership.sent', { at: absoluteDateTime(at) })}</p>}
      <details className="mt-1">
        <summary className="w-fit cursor-pointer py-1 text-ink hover:text-accent">{t('ownership.showFile')}</summary>
        {/* A file can be longer than the screen: it scrolls by itself, and the keyboard can reach it. */}
        <pre tabIndex={0} aria-label={t('ownership.file')} className="m-0 mt-1 max-h-96 overflow-auto border border-rule bg-chrome p-3 font-mono text-14 text-ink">{content}</pre>
      </details>
    </div>
  );
}

function Missing({ what, path }: { what: string; path: string }) {
  const { t } = useTranslation();
  return (
    <p className="m-0 mt-2 max-w-[72ch] text-15">
      {what} <span className="text-ink-2">{t('ownership.howToSend')} <code className="font-mono text-14 [overflow-wrap:anywhere]">PUT {path}</code></span>
    </p>
  );
}

function Rules({ o, id }: { o: Codeowners; id: string }) {
  const { t } = useTranslation();
  if (!o.content) return <Missing what={t('ownership.noCodeowners')} path={`/api/v1/applications/${id}/codeowners`} />;
  return (
    <>
      {o.invalid_lines.length > 0 && (
        <p role="note" className="m-0 mt-2 max-w-[72ch] text-15">
          <strong className="font-semibold">{t('ownership.skipped', { count: o.invalid_lines.length, lines: o.invalid_lines.join(', ') })}</strong>{' '}
          <span className="text-ink-2">{t('ownership.skippedWhy')}</span>
        </p>
      )}
      {o.rules.length === 0 ? (
        <p className="m-0 mt-2 text-15">{t('ownership.noRules')}</p>
      ) : (
        <div className="mt-2 max-h-[32rem] overflow-auto">
          <Table aria-label={t('ownership.rules')}>
            <colgroup><col className="w-[60px]" /><col className="w-[42%]" /><col /></colgroup>
            <THead className="sticky top-0">
              <tr><Th align="end">{t('ownership.colLine')}</Th><Th>{t('ownership.colPath')}</Th><Th>{t('ownership.colOwners')}</Th></tr>
            </THead>
            <TBody>
              {o.rules.map((r) => (
                <Tr key={r.line} className="h-9">
                  <Td align="end" className="text-ink-2 tnum">{r.line}</Td>
                  <Td className="whitespace-normal font-mono text-14 [overflow-wrap:anywhere]">{r.pattern}</Td>
                  <Td className="whitespace-normal [overflow-wrap:anywhere]">
                    {r.owners.length > 0 ? r.owners.join(', ') : <span className="text-ink-2">{t('ownership.nobody')}</span>}
                  </Td>
                </Tr>
              ))}
            </TBody>
          </Table>
        </div>
      )}
      <Sent by={o.updated_by} at={o.updated_at} content={o.content} />
    </>
  );
}

function Entity({ c, id }: { c: CatalogInfo; id: string }) {
  const { t } = useTranslation();
  const e = c.entity;
  if (!e) return <Missing what={t('ownership.noEntity')} path={`/api/v1/applications/${id}/catalog-info`} />;
  const others = c.entities.filter((x) => x.ref !== e.ref);
  const rows: [string, ReactNode][] = [
    [t('ownership.entity'), <span key="r" className="font-mono text-14">{e.ref}</span>],
    [t('ownership.entityOwner'), <span key="o" className="font-mono text-14">{e.owner}</span>],
  ];
  if (e.type) rows.push([t('ownership.entityType'), e.type]);
  if (e.lifecycle) rows.push([t('ownership.entityLifecycle'), e.lifecycle]);
  if (e.system) rows.push([t('ownership.entitySystem'), <span key="s" className="font-mono text-14">{e.system}</span>]);
  if (others.length > 0) rows.push([t('ownership.entityOthers'), <span key="x" className="font-mono text-14">{others.map((x) => x.ref).join(', ')}</span>]);
  return (
    <>
      <Facts rows={rows} />
      <Sent by={c.updated_by} at={c.updated_at} content={c.content} />
    </>
  );
}
