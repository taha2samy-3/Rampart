import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { getApplicationFreshness, qk, toProblem } from '@/api';
import type { ApplicationFreshness, FreshnessAnalyzer } from '@/api/types';
import { IconWarning, ProblemMessage, Skeleton, Table, TBody, Td, Th, THead, Tr } from '@/components';
import { absoluteDateTime, relativeDays } from '@/lib/format';

export const analyzerFailed = (a: FreshnessAnalyzer) => a.state === 'failed' || a.state === 'timed_out';

/** When the application was last analysed, and how old the data of the feeds is. */
export function useApplicationFreshness(appId: string) {
  return useQuery<ApplicationFreshness>({
    queryKey: qk.applications.freshness(appId),
    queryFn: ({ signal }) => getApplicationFreshness(appId, signal),
    staleTime: 15_000,
  });
}

function When({ iso }: { iso?: string | null }) {
  const { t } = useTranslation();
  if (!iso) return <span className="text-ink-2">{t('freshness.never')}</span>;
  return <span title={absoluteDateTime(iso)}>{relativeDays(iso)}</span>;
}

function State({ word, failed, why }: { word: string; failed: boolean; why?: string }) {
  return (
    <>
      <span className={failed ? 'inline-flex items-center gap-1.5 text-critical' : undefined}>
        {failed && <IconWarning className="size-3.5 shrink-0" aria-hidden />}
        {word}
      </span>
      {why && <span className="block text-14 text-ink-2 [overflow-wrap:anywhere]">{why}</span>}
    </>
  );
}

export function ApplicationFreshnessSection({ appId }: { appId: string }) {
  const { t } = useTranslation();
  const query = useApplicationFreshness(appId);
  if (query.isPending) {
    return (
      <div className="mt-4 space-y-2" role="status" aria-busy="true" aria-label={t('freshness.loading')}>
        <Skeleton className="h-5 w-48" />
        <Skeleton className="h-8 w-full" />
        <Skeleton className="h-8 w-full" />
      </div>
    );
  }
  if (query.isError) return <ProblemMessage className="mt-4" problem={toProblem(query.error)} title={t('freshness.loadFailed')} onRetry={() => void query.refetch()} />;

  const { analyzers, feeds, sbom, rescored_at: newest } = query.data;
  return (
    <div className="mt-4 space-y-8">
      <section aria-labelledby="app-analyzers">
        <h3 id="app-analyzers" className="m-0 text-16 font-semibold">{t('freshness.analyzers')}</h3>
        <p className="m-0 mt-1 max-w-[72ch] text-15 text-ink-2">{t('freshness.analyzersIntro')}</p>
        {analyzers.length === 0 ? (
          <p className="m-0 mt-2 text-15">{t(sbom ? 'freshness.noAnalyzers' : 'freshness.needsSbom')}</p>
        ) : (
          <Table aria-labelledby="app-analyzers" className="mt-2">
            <colgroup>
              <col /><col className="w-[38%] max-sm:w-[30%]" /><col className="w-[118px] max-sm:w-[112px]" /><col className="w-[72px] max-sm:hidden" /><col className="w-[64px] max-sm:hidden" /><col className="w-[76px] max-sm:hidden" />
            </colgroup>
            <THead>
              <tr>
                <Th>{t('freshness.colAnalyzer')}</Th>
                <Th>{t('freshness.colState')}</Th>
                <Th>{t('freshness.colLast')}</Th>
                <Th align="end" className="max-sm:hidden">{t('freshness.colFound')}</Th>
                <Th align="end" className="max-sm:hidden">{t('freshness.colNew')}</Th>
                <Th align="end" className="max-sm:hidden">{t('freshness.colClosed')}</Th>
              </tr>
            </THead>
            <TBody>
              {analyzers.map((a) => (
                <Tr key={`${a.kind}-${a.scope ?? ''}-${a.name}`} className="h-11 align-top [&>td]:py-2.5">
                  <Td className="whitespace-normal font-medium [overflow-wrap:anywhere]">{a.name}</Td>
                  <Td className="whitespace-normal">
                    <State
                      word={t(`freshness.state.${a.state}`, { defaultValue: a.state })}
                      failed={analyzerFailed(a)}
                      why={a.error || (a.state === 'running' && a.in_progress_since ? t('freshness.runningSince', { time: absoluteDateTime(a.in_progress_since) }) : undefined)}
                    />
                  </Td>
                  <Td><When iso={a.last_analysed_at} /></Td>
                  {/* An analysis that did not finish has counted nothing. */}
                  <Td align="end" className="max-sm:hidden">{a.state === 'completed' ? a.findings : ''}</Td>
                  <Td align="end" className="max-sm:hidden">{a.state === 'completed' ? a.created : ''}</Td>
                  <Td align="end" className="max-sm:hidden">{a.state === 'completed' ? a.closed : ''}</Td>
                </Tr>
              ))}
            </TBody>
          </Table>
        )}
      </section>

      <section aria-labelledby="app-feeds">
        <h3 id="app-feeds" className="m-0 text-16 font-semibold">{t('freshness.feeds')}</h3>
        <p className="m-0 mt-1 max-w-[72ch] text-15 text-ink-2">{t('freshness.feedsIntro')}</p>
        {newest && <p className="m-0 mt-1 text-15" title={absoluteDateTime(newest)}>{t('freshness.newestData', { when: relativeDays(newest) })}</p>}
        {feeds.length === 0 ? (
          <p className="m-0 mt-2 text-15">{t('freshness.noFeeds')}</p>
        ) : (
          <Table aria-labelledby="app-feeds" className="mt-2">
            <colgroup><col /><col className="w-[38%] max-sm:w-[30%]" /><col className="w-[118px] max-sm:w-[112px]" /></colgroup>
            <THead>
              <tr>
                <Th>{t('freshness.colFeed')}</Th>
                <Th>{t('freshness.colState')}</Th>
                <Th>{t('freshness.colSynced')}</Th>
              </tr>
            </THead>
            <TBody>
              {feeds.map((f) => (
                <Tr key={f.name} className="h-10 align-top [&>td]:py-2">
                  <Td className="whitespace-normal">{f.display_name || f.name}</Td>
                  <Td className="whitespace-normal">
                    <State word={t(`freshness.feedState.${f.status}`, { defaultValue: f.status })} failed={f.status === 'error'} why={f.error} />
                  </Td>
                  <Td><When iso={f.last_sync} /></Td>
                </Tr>
              ))}
            </TBody>
          </Table>
        )}
      </section>
    </div>
  );
}
