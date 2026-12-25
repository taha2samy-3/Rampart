import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { listApplicationProvenance, provenanceBundleUrl, qk, toProblem } from '@/api';
import type { ApplicationPage, BuildProvenance } from '@/api/types';
import { EmptyState, ProblemMessage, Skeleton, Table, TBody, Td, Th, THead, Tr } from '@/components';
import { absoluteDateTime, shortAge } from '@/lib/format';

/** "https://github.com/acme/build/.github/workflows/build.yml@refs/heads/main" reads "acme/build · build.yml@main". */
export function workflowLabel(uri: string): string {
  const m = /^https:\/\/github\.com\/([^/]+\/[^/]+)\/\.github\/workflows\/([^@]+)(?:@refs\/(?:heads|tags)\/(.+))?$/.exec(uri);
  if (!m) return uri;
  return `${m[1]} · ${m[2]}${m[3] ? `@${m[3]}` : ''}`;
}

function shortDigest(d: string): string {
  return d.startsWith('sha256:') ? `sha256:${d.slice(7, 19)}` : d;
}

/**
 * The application's verified SLSA build provenance (G3, D194): what CI sent, what the server verified, and the level
 * its roots of trust gave each build. Nothing here is claimed by the provenance itself.
 */
export function ApplicationProvenanceSection({ app }: { app: ApplicationPage }) {
  const { t } = useTranslation();
  const q = useQuery({
    queryKey: qk.applications.provenance(app.id),
    queryFn: ({ signal }) => listApplicationProvenance(app.id, signal),
    retry: false,
  });

  return (
    <section aria-labelledby="app-provenance" className="mt-6">
      <h3 id="app-provenance" className="m-0 text-16 font-semibold text-ink">{t('apps.provenance.title')}</h3>
      <p className="m-0 mb-3 mt-1 text-14 text-ink-2">{t('apps.provenance.help')}</p>
      {q.isPending ? (
        <Skeleton className="h-16 w-full" />
      ) : q.isError ? (
        <ProblemMessage problem={toProblem(q.error)} title={t('apps.provenance.loadFailed')} onRetry={() => void q.refetch()} />
      ) : (
        <>
          {!q.data.configured && <p role="status" className="m-0 mb-3 text-15 text-ink-2">{t('apps.provenance.notConfigured')}</p>}
          {q.data.items.length === 0 ? (
            <EmptyState className="p-0 text-left" title={t('apps.provenance.empty')}>
              {t('apps.provenance.emptyHelp', { path: `/api/v1/applications/${app.id}/provenance` })}
            </EmptyState>
          ) : (
            <Table aria-label={t('apps.provenance.title')}>
              <THead>
                <tr>
                  <Th>{t('apps.provenance.colLevel')}</Th>
                  <Th>{t('apps.provenance.colArtifact')}</Th>
                  <Th>{t('apps.provenance.colSource')}</Th>
                  <Th>{t('apps.provenance.colBuilder')}</Th>
                  <Th align="end">{t('apps.provenance.colSigned')}</Th>
                </tr>
              </THead>
              <TBody>
                {q.data.items.map((p) => (
                  <ProvenanceRow key={p.id} appId={app.id} p={p} />
                ))}
              </TBody>
            </Table>
          )}
        </>
      )}
    </section>
  );
}

function ProvenanceRow({ appId, p }: { appId: string; p: BuildProvenance }) {
  const { t } = useTranslation();
  const repo = p.source_repository.replace(/^https:\/\/github\.com\//, '');
  return (
    <Tr className="h-10 align-top">
      <Td>
        <span className="font-mono text-15 font-semibold text-ink">{t('apps.provenance.level', { level: p.level })}</span>
        <span className="block text-14 text-ink-2">{p.level_reason}</span>
      </Td>
      <Td>
        <span className="block">{p.artifact_name || t('apps.provenance.unnamed')}</span>
        <span className="font-mono text-14 text-ink-2" title={p.artifact_digest}>{shortDigest(p.artifact_digest)}</span>
      </Td>
      <Td>
        <span className="block">{repo}</span>
        <span className="font-mono text-14 text-ink-2" title={p.source_digest}>{p.source_ref.replace(/^refs\/(heads|tags)\//, '')}{p.source_digest ? ` · ${p.source_digest.slice(0, 7)}` : ''}</span>
      </Td>
      <Td>
        <span className="block" title={p.builder}>{workflowLabel(p.builder)}</span>
        <span className="text-14 text-ink-2">{p.runner_environment === 'github-hosted' ? t('apps.provenance.hosted') : t('apps.provenance.notHosted', { runner: p.runner_environment || '?' })}</span>
      </Td>
      <Td align="end">
        <span className="block text-ink-2" title={absoluteDateTime(p.signed_at)}>{shortAge(p.signed_at)}</span>
        <a className="text-14" href={provenanceBundleUrl(appId, p.id)} download>{t('apps.provenance.bundle')}</a>
      </Td>
    </Tr>
  );
}
