import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { getTrackerScreen, listTicketTrackers, qk, toProblem } from '@/api';
import type { MappingKind } from '@/api/types';
import { useAccess } from '@/app/useAccess';
import { EmptyState, ProblemMessage, Spinner, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components';
import { IconFile, IconLink, IconTicketing } from '@/components/icons';
import { TrackerMappings } from './TrackerMappings';
import { TrackerPage } from './TrackerPage';
import { TrackerStates } from './TrackerStates';
import { TrackerTryOut } from './TrackerTryOut';

export interface TrackerSearch {
  tab?: 'try';
  kind?: MappingKind;
  /** A page of the container's own. */
  page?: string;
}

/** The screen of one tracker. Its container says what is on it, and it is drawn here, so every platform looks the same (D282). */
export function TrackerRoute({ name, search }: { name: string; search: TrackerSearch }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const mayManage = useAccess().can(undefined, 'integrations.manage');
  const q = useQuery({ queryKey: qk.tickets.screen(name), queryFn: ({ signal }) => getTrackerScreen(name, signal), enabled: mayManage });

  useEffect(() => {
    document.title = `${name} · ${t('ticketing.title')} · Rampart`;
  }, [name, t]);

  return (
    <div className="mx-auto max-w-7xl p-6">
      <Link to="/ticketing" search={{ tab: 'bindings' }} className="text-15">{t('ticketing.screen.back')}</Link>
      <h1 className="display m-0 mt-1 flex items-center gap-2.5 text-22 font-semibold leading-tight">
        <IconTicketing width={32} height={32} strokeWidth={1.25} className="shrink-0 text-accent" />
        <span className="min-w-0 break-words">{name}</span>
      </h1>
      {q.data?.place && <p className="m-0 mt-1 break-words text-15 text-ink-2">{q.data.place}</p>}
      {mayManage && <Works name={name} />}
      <TrackerStates only={name} />

      {!mayManage ? (
        <EmptyState title={t('ticketing.screen.adminOnly')}>{t('ticketing.screen.adminOnlyHint')}</EmptyState>
      ) : q.isPending ? (
        <p role="status" className="flex items-center gap-2 py-8 text-15 text-ink-2"><Spinner size={16} /> {t('ticketing.screen.loading')}</p>
      ) : q.isError ? (
        <ProblemMessage problem={toProblem(q.error)} title={t('ticketing.screen.failed', { name })} onRetry={() => void q.refetch()} className="mt-4" />
      ) : !q.data.supported ? (
        <EmptyState title={t('ticketing.screen.none')}>{t('ticketing.screen.noneHint')}</EmptyState>
      ) : (
        <Tabs
          value={q.data.pages.some((p) => p.id === search.page) ? `page:${search.page}` : (search.tab ?? 'mapping')}
          onValueChange={(v) => void navigate({ to: '/ticketing/$name', params: { name }, search: v.startsWith('page:') ? { page: v.slice(5) } : v === 'try' ? { tab: 'try' } : {}, replace: true })}
          className="mt-4"
        >
          <TabsList label={t('ticketing.screen.tabs', { name })}>
            <TabsTrigger value="mapping" icon={IconLink}>{t('ticketing.screen.mapping')}</TabsTrigger>
            <TabsTrigger value="try" icon={IconTicketing}>{t('ticketing.screen.tryIt')}</TabsTrigger>
            {q.data.pages.map((p) => <TabsTrigger key={p.id} value={`page:${p.id}`} icon={IconFile}>{p.title}</TabsTrigger>)}
          </TabsList>
          <TabsContent value="mapping"><TrackerMappings name={name} screen={q.data} kind={search.kind} /></TabsContent>
          <TabsContent value="try"><TrackerTryOut name={name} preview={q.data.preview} /></TabsContent>
          {q.data.pages.map((p) => <TabsContent key={p.id} value={`page:${p.id}`}><TrackerPage name={name} page={p} /></TabsContent>)}
        </Tabs>
      )}
    </div>
  );
}

/** One line while the tracker does its work. What needs a person is said by TrackerStates, and nothing about a tracker that was never used. */
function Works({ name }: { name: string }) {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.tickets.trackers(), queryFn: ({ signal }) => listTicketTrackers(signal) });
  const s = q.data?.states.find((x) => x.connector === name);
  if (s?.health.state !== 'working') return null;
  return <p className="m-0 mt-1 text-15 text-ink-2">{t(s.active ? 'ticketing.screen.works' : 'ticketing.screen.notUsed')}</p>;
}
