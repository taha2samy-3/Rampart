import { useEffect } from 'react';
import { useQuery } from '@tanstack/react-query';
import { listIdentityProviders, qk, toProblem } from '@/api';
import { EmptyState, ProblemMessage, Spinner, Table, TBody, Td, Th, THead, Tr } from '@/components';

/** Lists configured OIDC and SAML IdentityProvider / ClusterIdentityProvider resources (Phase 4). */
export function IdentityProvidersRoute() {
  useEffect(() => {
    document.title = 'Identity providers · Rampart';
  }, []);

  const q = useQuery({
    queryKey: qk.identityProviders.list(),
    queryFn: ({ signal }) => listIdentityProviders(signal),
  });

  return (
    <div className="flex h-full min-h-0 flex-col overflow-auto px-6 py-5">
      <header className="mb-4 border-b border-rule pb-3">
        <h1 className="display text-20 font-semibold">Identity providers</h1>
        <p className="mt-1 text-13 text-ink-2">
          OIDC and SAML 2.0 providers configured via IdentityProvider or ClusterIdentityProvider resources.
        </p>
      </header>

      {q.isPending && (
        <div className="flex h-40 items-center justify-center" aria-busy="true">
          <Spinner size={24} />
        </div>
      )}
      {q.isError && (
        <ProblemMessage
          problem={toProblem(q.error)}
          title="Could not load identity providers"
          onRetry={() => void q.refetch()}
          className="mt-4"
        />
      )}
      {q.data && q.data.items.length === 0 && (
        <EmptyState className="mt-6" title="No identity provider is configured.">
          Add an IdentityProvider or ClusterIdentityProvider manifest for OIDC or SAML sign-in.
        </EmptyState>
      )}
      {q.data && q.data.items.length > 0 && (
        <Table aria-label="Identity providers">
          <THead>
            <Tr>
              <Th>Name</Th>
              <Th>Type</Th>
              <Th>Scope</Th>
              <Th>Issuer / Entity ID</Th>
              <Th>Email domains</Th>
              <Th>SP Metadata</Th>
              <Th>Status</Th>
            </Tr>
          </THead>
          <TBody>
            {q.data.items.map((p) => (
              <Tr key={p.id}>
                <Td className="font-medium">{p.display_name || p.name}</Td>
                <Td className="font-mono text-12 uppercase">{p.type}</Td>
                <Td>{p.scope === 'cluster' ? 'Cluster' : 'Tenant'}</Td>
                <Td className="font-mono text-12 text-ink-2">{p.issuer || p.entity_id || '—'}</Td>
                <Td className="text-12 text-ink-2">
                  {p.email_domains?.length ? p.email_domains.join(', ') : 'Any'}
                  {!!p.unapproved_domains?.length && (
                    <p className="text-ink">Waiting for approval: {p.unapproved_domains.join(', ')}</p>
                  )}
                </Td>
                <Td className="font-mono text-12 text-ink-2">{p.saml_metadata_endpoint || '—'}</Td>
                <Td className="text-12">{p.enabled ? 'Enabled' : 'Disabled'}</Td>
              </Tr>
            ))}
          </TBody>
        </Table>
      )}
    </div>
  );
}
