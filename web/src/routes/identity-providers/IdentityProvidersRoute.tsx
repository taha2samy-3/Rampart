import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { listIdentityProviders, qk, toProblem } from '@/api';
import type { IdentityProviderSummary } from '@/api/types';
import { formatDateTime } from '@/lib/format';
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
        <h1 className="display text-22 font-semibold">Identity providers</h1>
        <p className="mt-1 text-15 text-ink-2">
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
        <div className="overflow-x-auto"><Table stack aria-label="Identity providers" className="min-w-[1211px]">
          <colgroup>
            <col className="w-[160px]" /><col className="w-[69px]" /><col className="w-[87px]" /><col /><col className="w-[149px]" /><col className="w-[229px]" /><col className="w-[251px]" /><col className="w-[87px]" />
          </colgroup>
          <THead>
            <Tr>
              <Th>Name</Th>
              <Th>Type</Th>
              <Th>Scope</Th>
              <Th>Issuer / Entity ID</Th>
              <Th>Email domains</Th>
              <Th>People it sent</Th>
              <Th>Addresses to enter at the provider</Th>
              <Th>Status</Th>
            </Tr>
          </THead>
          <TBody>
            {q.data.items.map((p) => (
              <Tr key={p.id}>
                <Td className="font-medium">{p.display_name || p.name}</Td>
                <Td>{p.type.toUpperCase()}</Td>
                <Td>{p.scope === 'cluster' ? 'Cluster' : 'Tenant'}</Td>
                <Td className="font-mono text-14 text-ink-2" title={p.issuer || p.entity_id}>{p.issuer || p.entity_id || '—'}</Td>
                <Td className="text-14 text-ink-2">
                  {p.email_domains?.length ? p.email_domains.join(', ') : 'Any'}
                  {!!p.unapproved_domains?.length && (
                    <p className="text-ink">Waiting for approval: {p.unapproved_domains.join(', ')}</p>
                  )}
                </Td>
                <Td className="whitespace-normal py-1.5 text-14">{p.scim ? <Sent scim={p.scim} /> : <span className="text-ink-2">Not connected</span>}</Td>
                <Td className="whitespace-normal py-1.5 text-14">
                  {p.scim && <Address label="SCIM" path={p.scim.endpoint} provider={p.name} />}
                  {p.saml_metadata_endpoint && <Address label="SAML metadata" path={p.saml_metadata_endpoint} provider={p.name} />}
                  {!p.scim && !p.saml_metadata_endpoint && <span className="text-ink-2">None</span>}
                </Td>
                <Td className="text-14">{p.enabled ? 'Enabled' : 'Disabled'}</Td>
              </Tr>
            ))}
          </TBody>
        </Table></div>
      )}
    </div>
  );
}

const count = (n: number, one: string, many: string) => `${n.toLocaleString()} ${n === 1 ? one : many}`;

/** What the provider sent with SCIM (docs/16 D235). */
function Sent({ scim }: { scim: NonNullable<IdentityProviderSummary['scim']> }) {
  if (!scim.last_change) return <>Nothing yet</>;
  return (
    <>
      <p className="m-0">{count(scim.users, 'person', 'people')}, {count(scim.groups, 'group', 'groups')}</p>
      {scim.switched_off > 0 && <p className="m-0">{scim.switched_off.toLocaleString()} switched off</p>}
      <p className="m-0 text-ink-2">Last change <time dateTime={scim.last_change}>{formatDateTime(scim.last_change)}</time></p>
    </>
  );
}

/** An address of this server that is entered at the provider. */
function Address({ label, path, provider }: { label: string; path: string; provider: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(window.location.origin + path);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard blocked: the text stays selectable */
    }
  };
  return (
    <div className="mb-1 last:mb-0">
      <div className="flex items-center gap-2">
        <span className="text-ink-2">{label}</span>
        <button type="button" onClick={() => void copy()} aria-label={`Copy the ${label} address of ${provider}`} className="text-accent underline-offset-2 hover:underline">
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      <code className="block font-mono [overflow-wrap:anywhere]">{path}</code>
    </div>
  );
}
