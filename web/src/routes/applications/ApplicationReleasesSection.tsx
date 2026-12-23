import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { listApplicationReleases, qk, toProblem } from '@/api';
import type { ApplicationPage } from '@/api/types';
import { ProblemMessage, Skeleton, Table, TBody, Td, Th, THead, Tr } from '@/components';
import { absoluteDate, shortAge } from '@/lib/format';

/**
 * The releases of an application of type repo (D173): the tags of its repository that match spec.releases.tags, the
 * latest first. An application of another kind has none, so the section is not shown.
 */
export function ApplicationReleasesSection({ app }: { app: ApplicationPage }) {
  const { t } = useTranslation();
  const isRepo = app.type === 'repo';
  const q = useQuery({
    queryKey: qk.applications.releases(app.id),
    queryFn: ({ signal }) => listApplicationReleases(app.id, signal),
    enabled: isRepo,
    retry: false,
  });
  if (!isRepo) return null;
  return (
    <section className="mt-6" aria-labelledby="app-releases">
      <h2 id="app-releases" className="mb-1 text-14 font-semibold">{t('apps.releases.title')}</h2>
      {q.isPending ? (
        <Skeleton className="h-10 w-full" />
      ) : q.isError ? (
        <ProblemMessage problem={toProblem(q.error)} title={t('apps.releases.loadFailed')} onRetry={() => void q.refetch()} />
      ) : q.data.releases.length === 0 ? (
        <p className="m-0 text-13 text-ink-2">
          {q.data.patterns.length === 0 ? t('apps.releases.notConfigured') : t('apps.releases.none', { patterns: q.data.patterns.join(', ') })}
        </p>
      ) : (
        <Table aria-label={t('apps.releases.title')}>
          <THead>
            <tr>
              <Th>{t('apps.releases.colTag')}</Th>
              <Th>{t('apps.releases.colCommit')}</Th>
              <Th>{t('apps.releases.colSBOM')}</Th>
              <Th align="end">{t('apps.releases.colFirst')}</Th>
              <Th align="end">{t('apps.releases.colLast')}</Th>
            </tr>
          </THead>
          <TBody>
            {q.data.releases.map((r) => (
              <Tr key={r.tag} className="h-9">
                <Td>
                  <span className="font-mono text-12 font-semibold">{r.tag}</span>
                  {r.latest && <span className="ms-2 text-12 text-ink-2">{t('apps.releases.latest')}</span>}
                </Td>
                <Td className="font-mono text-12 text-ink-2" title={r.commit}>{r.commit ? r.commit.slice(0, 7) : t('apps.releases.noCommit')}</Td>
                <Td className="text-ink-2">{r.sbomId ? t('apps.releases.sbomKept') : t('apps.releases.sbomNone')}</Td>
                <Td align="end" className="text-ink-2" title={absoluteDate(r.firstSeen)}>{shortAge(r.firstSeen)}</Td>
                <Td align="end" className="text-ink-2" title={absoluteDate(r.lastSeen)}>{shortAge(r.lastSeen)}</Td>
              </Tr>
            ))}
          </TBody>
        </Table>
      )}
    </section>
  );
}
