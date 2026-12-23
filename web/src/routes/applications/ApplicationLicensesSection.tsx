import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get, listLicenseGroups, listSPDXLicenses, ProblemError, qk, toProblem } from '@/api';
import type { ApplicationPage, LicenseGroupItem } from '@/api/types';
import type { AppPackage } from './ApplicationSBOMSection';
import {
  EmptyState,
  Input,
  ProblemMessage,
  Select,
  Spinner,
  Table,
  TBody,
  Td,
  Th,
  THead,
  Tr,
} from '@/components';
import { fsfWords, groupWords, isNotRecognised, licenceLabel, namesNotOsiApproved, NO_LICENCE, osiWords } from '@/lib/license';

/**
 * The licences of an application's components, read as SPDX by the server, and the licence groups they are in (D158).
 * Nothing here classifies a licence: the groups come from ClusterLicenseGroup and LicenseGroup resources through
 * GET /api/v1/license-groups, and each component row names the groups the server resolved it to.
 */

interface LicenceRow {
  label: string;
  packages: AppPackage[];
  groups: string[];
  notRecognised: boolean;
  none: boolean;
}

export function ApplicationLicensesSection({ app }: { app: ApplicationPage }) {
  const { t } = useTranslation();
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<string>('all');
  const [selectedLicense, setSelectedLicense] = useState<string | null>(null);

  const query = useQuery({
    queryKey: ['applications', app.id, 'components'],
    queryFn: async ({ signal }) => {
      try {
        const res = await get<{ components: AppPackage[] }>(
          `/api/v1/applications/${encodeURIComponent(app.id)}/components`,
          { signal }
        );
        return res.components ?? [];
      } catch (err: unknown) {
        if (err instanceof ProblemError && err.status === 404) {
          const res = await get<{ components: AppPackage[] }>(
            `/api/v1/inventory/components?limit=1000&application=${encodeURIComponent(app.id)}`,
            { signal }
          );
          return (res.components ?? []).filter(
            (c) =>
              c.application_name &&
              (c.application_name.toLowerCase() === app.name.toLowerCase() ||
                (app.slug && c.application_name.toLowerCase() === app.slug.toLowerCase()))
          );
        }
        throw err;
      }
    },
  });

  const groupsQuery = useQuery({
    queryKey: qk.licenseGroups.list(),
    queryFn: ({ signal }) => listLicenseGroups(signal),
  });

  const spdxQuery = useQuery({
    queryKey: qk.licenses.list(),
    queryFn: ({ signal }) => listSPDXLicenses(signal),
  });
  const spdx = useMemo(() => new Map((spdxQuery.data?.items ?? []).map((l) => [l.id, l])), [spdxQuery.data]);
  const hasSpdx = spdx.size > 0;

  const packages = useMemo(() => query.data ?? [], [query.data]);
  const allGroups = useMemo(() => groupsQuery.data?.items ?? [], [groupsQuery.data]);
  const readyGroups = useMemo(() => allGroups.filter((g) => g.state === 'ready'), [allGroups]);
  const refusedGroups = useMemo(() => allGroups.filter((g) => g.state !== 'ready'), [allGroups]);
  const hasGroups = readyGroups.length > 0;

  const rows = useMemo(() => {
    const map = new Map<string, AppPackage[]>();
    for (const p of packages) {
      const label = licenceLabel(p);
      const arr = map.get(label) ?? [];
      arr.push(p);
      map.set(label, arr);
    }
    const out: LicenceRow[] = [];
    for (const [label, pkgs] of map.entries()) {
      const first = pkgs[0]!;
      out.push({
        label,
        packages: pkgs,
        groups: first.license_groups ?? [],
        notRecognised: isNotRecognised(first),
        none: label === NO_LICENCE,
      });
    }
    return out.sort((a, b) => b.packages.length - a.packages.length || a.label.localeCompare(b.label));
  }, [packages]);

  const counts = useMemo(() => {
    const byGroup = new Map<string, number>();
    let unrecognised = 0;
    let none = 0;
    let noGroup = 0;
    for (const p of packages) {
      const keys = p.license_groups ?? [];
      for (const k of keys) byGroup.set(k, (byGroup.get(k) ?? 0) + 1);
      if (licenceLabel(p) === NO_LICENCE) none++;
      else if (isNotRecognised(p)) unrecognised++;
      if (keys.length === 0) noGroup++;
    }
    return { byGroup, unrecognised, none, noGroup };
  }, [packages]);

  const filteredRows = useMemo(() => {
    let list = rows;
    if (filter === 'unrecognised') list = list.filter((r) => r.notRecognised);
    else if (filter === 'none') list = list.filter((r) => r.none);
    else if (filter === 'nogroup') list = list.filter((r) => r.groups.length === 0 && !r.none);
    else if (filter === 'notosi') list = list.filter((r) => namesNotOsiApproved(r.packages[0]!, spdx));
    else if (filter.startsWith('group:')) {
      const key = filter.slice('group:'.length);
      list = list.filter((r) => r.groups.includes(key));
    }
    if (search.trim() !== '') {
      const q = search.toLowerCase();
      list = list.filter(
        (r) =>
          r.label.toLowerCase().includes(q) ||
          r.packages.some((p) => p.name.toLowerCase().includes(q) || (p.purl && p.purl.toLowerCase().includes(q)))
      );
    }
    return list;
  }, [rows, filter, search, spdx]);

  const activeRow = useMemo(
    () => (selectedLicense ? rows.find((r) => r.label === selectedLicense) ?? null : null),
    [rows, selectedLicense]
  );

  if (query.isPending) {
    return (
      <div className="flex h-48 items-center justify-center">
        <Spinner size={24} />
      </div>
    );
  }

  if (query.isError) {
    return (
      <div className="py-4">
        <ProblemMessage
          problem={toProblem(query.error)}
          title={t('apps.sbomLoadFailed', { defaultValue: 'Failed to load license inventory' })}
          onRetry={() => void query.refetch()}
        />
      </div>
    );
  }

  const filterOptions = [
    { value: 'all', label: 'All licences' },
    ...readyGroups.map((g) => ({ value: `group:${g.key}`, label: `In ${g.key}` })),
    ...(hasGroups ? [{ value: 'nogroup', label: 'In no group' }] : []),
    ...(hasSpdx ? [{ value: 'notosi', label: 'Names a licence the OSI did not approve' }] : []),
    { value: 'unrecognised', label: 'Not recognised' },
    { value: 'none', label: 'No licence stated' },
  ];

  return (
    <div className="space-y-6 pt-2">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Metric label="Packages" value={packages.length} />
        <Metric label="Distinct licences" value={rows.filter((r) => !r.none).length} />
        <Metric label="Not recognised" value={counts.unrecognised} unit="pkgs" />
        <Metric label="No licence stated" value={counts.none} unit="pkgs" />
      </div>

      <LicenceGroupsSummary
        state={groupsQuery.isPending ? 'loading' : groupsQuery.isError ? 'error' : 'ready'}
        onRetry={() => void groupsQuery.refetch()}
        ready={readyGroups}
        refused={refusedGroups}
        counts={counts.byGroup}
        noGroup={counts.noGroup}
        spdxVersion={groupsQuery.data?.spdx_list_version ?? ''}
      />

      <p className="max-w-[72ch] text-12 text-ink-2">
        {hasSpdx
          ? `Whether the OSI approved a licence and the FSF calls it free is what the SPDX licence list ${spdxQuery.data?.list_version ?? ''} says.`
          : spdxQuery.isError
            ? 'The SPDX licence list could not be read, so what the OSI and the FSF say is not shown.'
            : spdxQuery.isPending
              ? 'Reading the SPDX licence list…'
              : 'What the OSI and the FSF say of a licence is not shown: the SPDX licence list is not synced (spdxLicenses in the ClusterFeed).'}
      </p>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="w-full sm:w-72">
          <Input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search licence or package..." />
        </div>
        <Select label="Show licences" value={filter} onValueChange={setFilter} options={filterOptions} />
      </div>

      {filteredRows.length === 0 ? (
        <EmptyState title="No licences found">
          {packages.length === 0
            ? 'No packages or SBOM components have been uploaded for this application yet.'
            : 'No licences matched your filter.'}
        </EmptyState>
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className={activeRow ? 'lg:col-span-7' : 'lg:col-span-12'}>
            <div className="overflow-hidden rounded-ctl border border-rule bg-surface">
              <Table>
                <THead>
                  <Tr>
                    <Th>Licence</Th>
                    {hasGroups && <Th>Licence groups</Th>}
                    {hasSpdx && <Th>OSI</Th>}
                    {hasSpdx && <Th>FSF</Th>}
                    <Th align="end">Packages</Th>
                    <Th align="end">Action</Th>
                  </Tr>
                </THead>
                <TBody>
                  {filteredRows.map((row) => {
                    const isSelected = selectedLicense === row.label;
                    return (
                      <Tr key={row.label} className={isSelected ? 'bg-chrome' : undefined}>
                        <Td className="text-13 text-ink">
                          <span className={row.none ? 'text-ink-2' : 'font-mono font-semibold'}>{row.label}</span>
                          {row.notRecognised && <span className="ms-2 text-12 text-ink-2">Not recognised as SPDX</span>}
                        </Td>
                        {hasGroups && (
                          <Td className="text-13 text-ink-2">{groupWords(row.packages[0]!)}</Td>
                        )}
                        {hasSpdx && <Td className="text-13 text-ink-2">{osiWords(row.packages[0]!, spdx)}</Td>}
                        {hasSpdx && <Td className="text-13 text-ink-2">{fsfWords(row.packages[0]!, spdx)}</Td>}
                        <Td align="end" className="text-13 text-ink">
                          {row.packages.length}
                        </Td>
                        <Td align="end">
                          <button
                            type="button"
                            onClick={() => setSelectedLicense(isSelected ? null : row.label)}
                            className="text-12 font-medium text-accent hover:underline"
                          >
                            {isSelected ? 'Hide Packages' : 'View Packages'}
                          </button>
                        </Td>
                      </Tr>
                    );
                  })}
                </TBody>
              </Table>
            </div>
          </div>

          {activeRow && (
            <div className="lg:col-span-5">
              <div className="rounded-ctl border border-rule bg-surface p-4">
                <div className="mb-3 flex items-center justify-between border-b border-rule pb-3">
                  <div>
                    <h3 className="text-14 font-semibold text-ink">{activeRow.label}</h3>
                    <p className="text-12 text-ink-2">
                      {activeRow.packages.length} package{activeRow.packages.length === 1 ? '' : 's'} with this licence
                    </p>
                  </div>
                  <button type="button" onClick={() => setSelectedLicense(null)} className="text-12 text-ink-2 hover:text-ink">
                    Close
                  </button>
                </div>

                <div className="max-h-[32rem] space-y-2.5 overflow-y-auto pr-1">
                  {activeRow.packages.map((pkg, idx) => {
                    const raw = (pkg.licenses ?? []).join(', ');
                    return (
                      <div
                        key={pkg.purl || `${pkg.name}@${pkg.version}-${idx}`}
                        className="rounded-ctl border border-rule/60 bg-chrome p-2.5 text-12"
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-semibold text-ink">{pkg.name}</span>
                          <span className="font-mono text-12 text-ink-2">{pkg.version}</span>
                        </div>
                        {pkg.purl && (
                          <p className="mt-1 truncate font-mono text-12 text-ink-2" title={pkg.purl}>
                            {pkg.purl}
                          </p>
                        )}
                        {raw !== '' && raw !== activeRow.label && (
                          <p className="mt-1 text-12 text-ink-2">As the SBOM gives it: {raw}</p>
                        )}
                        <div className="mt-2 flex items-center justify-between text-12 text-ink-2">
                          <span>{pkg.type || 'library'}</span>
                          {pkg.vulnerabilities > 0 ? (
                            <span className="font-medium text-critical">
                              {pkg.vulnerabilities} CVE{pkg.vulnerabilities === 1 ? '' : 's'}
                            </span>
                          ) : (
                            <span className="text-ink-2">No known CVEs</span>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function Metric({ label, value, unit }: { label: string; value: number; unit?: string }) {
  return (
    <div className="rounded-ctl border border-rule bg-surface p-3.5">
      <span className="text-12 font-medium text-ink-2">{label}</span>
      <p className="mt-1 text-20 font-semibold text-ink">
        {value} {unit && <span className="text-12 font-normal text-ink-2">{unit}</span>}
      </p>
    </div>
  );
}

/** The licence groups installed, what each holds and on what basis, and how many packages are in it. */
function LicenceGroupsSummary({
  state,
  onRetry,
  ready,
  refused,
  counts,
  noGroup,
  spdxVersion,
}: {
  state: 'loading' | 'error' | 'ready';
  onRetry: () => void;
  ready: LicenseGroupItem[];
  refused: LicenseGroupItem[];
  counts: Map<string, number>;
  noGroup: number;
  spdxVersion: string;
}) {
  if (state === 'loading') {
    return <p className="text-13 text-ink-2">Reading the licence groups…</p>;
  }
  if (state === 'error') {
    return (
      <p className="text-13 text-ink-2">
        The licence groups could not be read.{' '}
        <button type="button" onClick={onRetry} className="font-medium text-accent hover:underline">
          Try again
        </button>
      </p>
    );
  }
  return (
    <section aria-labelledby="licence-groups-heading" className="space-y-2">
      <h3 id="licence-groups-heading" className="text-14 font-semibold text-ink">
        Licence groups
      </h3>
      {ready.length === 0 ? (
        <div className="max-w-[72ch] text-13 text-ink-2">
          <p className="font-medium text-ink">No licence groups installed</p>
          <p className="mt-1">
            Licences are listed as the SBOM gives them, read as SPDX. To sort them into groups, install ClusterLicenseGroup or
            LicenseGroup resources; examples are in the rampart-policies chart, off by default.
          </p>
        </div>
      ) : (
        <div className="overflow-hidden rounded-ctl border border-rule bg-surface">
          <Table>
            <THead>
              <Tr>
                <Th>Group</Th>
                <Th>What it holds</Th>
                <Th>Basis</Th>
                <Th align="end">Packages</Th>
              </Tr>
            </THead>
            <TBody>
              {ready.map((g) => (
                <Tr key={g.key}>
                  <Td className="text-13 font-medium text-ink">
                    {g.key}
                    {g.scope === 'tenant' && <span className="ms-2 text-12 font-normal text-ink-2">this tenant</span>}
                  </Td>
                  <Td className="text-13 text-ink-2">
                    {g.description || `${g.licenses.length} licence${g.licenses.length === 1 ? '' : 's'}`}
                    <span className="mt-0.5 block font-mono text-12">{g.licenses.join(', ')}</span>
                  </Td>
                  <Td className="text-13 text-ink-2">{g.basis || 'Not stated'}</Td>
                  <Td align="end" className="text-13 text-ink">
                    {counts.get(g.key) ?? 0}
                  </Td>
                </Tr>
              ))}
              <Tr>
                <Td className="text-13 text-ink-2">In no group</Td>
                <Td className="text-13 text-ink-2">
                  A component is in a group when every way of complying with its licence involves a licence of the group.
                </Td>
                <Td />
                <Td align="end" className="text-13 text-ink">
                  {noGroup}
                </Td>
              </Tr>
            </TBody>
          </Table>
        </div>
      )}
      {refused.length > 0 && (
        <ul className="space-y-1 text-13 text-ink-2">
          {refused.map((g) => (
            <li key={g.key}>
              Licence group {g.key} is refused and places no component: {g.reason || 'its spec is not valid'}.
            </li>
          ))}
        </ul>
      )}
      {spdxVersion && <p className="text-12 text-ink-2">Licence ids are checked against the SPDX licence list {spdxVersion}.</p>}
    </section>
  );
}
