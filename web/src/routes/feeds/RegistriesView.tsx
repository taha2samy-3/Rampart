import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { listRegistries, qk, toProblem } from '@/api';
import { EmptyState, ProblemMessage, Spinner, Table, TBody, Td, Th, THead, Tr } from '@/components';

/** Lists configured ClusterPackageRegistry and PackageRegistry resources (W2). */
export function RegistriesView() {
  const { t } = useTranslation();
  const q = useQuery({
    queryKey: qk.registries.list(),
    queryFn: ({ signal }) => listRegistries(signal),
  });

  if (q.isPending) {
    return <div className="flex h-40 items-center justify-center"><Spinner size={24} /></div>;
  }
  if (q.isError) {
    return <ProblemMessage problem={toProblem(q.error)} title={t('feeds.loadFailed')} onRetry={() => void q.refetch()} className="mt-4" />;
  }
  const items = q.data?.items ?? [];
  if (items.length === 0) {
    return <EmptyState className="mt-6" title={t('feeds.registriesEmpty')}>{t('feeds.registriesSubtitle')}</EmptyState>;
  }
  return (
    <div className="mt-4">
      <p className="mb-3 text-13 text-ink-2">{t('feeds.registriesSubtitle')}</p>
      <Table aria-label={t('feeds.tabRegistries')}>
        <THead>
          <Tr>
            <Th>Name</Th>
            <Th>Scope</Th>
            <Th>Ecosystem</Th>
            <Th>URL</Th>
            <Th>Cache</Th>
            <Th>Status</Th>
          </Tr>
        </THead>
        <TBody>
          {items.map((r) => (
            <Tr key={`${r.origin}:${r.namespace ?? ''}:${r.name}`}>
              <Td className="font-medium">{r.name}</Td>
              <Td>{r.origin === 'cluster' ? 'Cluster' : r.namespace || 'Tenant'}</Td>
              <Td className="font-mono text-12">{r.spec.ecosystem}</Td>
              <Td className="font-mono text-12 text-ink-2">{r.spec.url || 'Default public registry'}</Td>
              <Td className="text-12 text-ink-2">{r.spec.cacheValidity || '24h'}</Td>
              <Td className="text-12">{r.error ? <span className="text-critical">{r.error}</span> : (r.spec.enabled === false ? 'Disabled' : 'Configured')}</Td>
            </Tr>
          ))}
        </TBody>
      </Table>
    </div>
  );
}
