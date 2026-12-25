import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { getApplicationSBOMDiff, getComponentHistory, listApplicationSBOMs, qk, toProblem } from '@/api';
import type { ComponentChange, DiffComponent, SBOMSummary } from '@/api/types';
import { Button, EmptyState, ProblemMessage, Select, Spinner, Table, TBody, Td, Th, THead, Tr } from '@/components';
import { absoluteDate, absoluteDateTime, relativeDays, shortId } from '@/lib/format';

// The SBOM history of an application (docs/54 W4, docs/16 D159): the uploads Rampart holds, what changed between any
// two of them, and when a package was first and last seen. Everything here is read from the stored SBOMs; nothing is
// computed in the browser beyond counting what the API returned.

const ALL = '__all__';

function uploadLabel(s: SBOMSummary, manyAssets: boolean): string {
  const where = manyAssets ? `${s.asset}, ${s.track}` : s.track;
  return `${absoluteDateTime(s.created_at)} (${where}, ${s.component_count} package${s.component_count === 1 ? '' : 's'})`;
}

const list = (xs: string[]) => (xs.length ? xs.join(', ') : 'None given');

export function ApplicationSBOMHistorySection({ appId }: { appId: string }) {
  const [track, setTrack] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [inspect, setInspect] = useState<string | null>(null);

  const sboms = useQuery({
    queryKey: qk.applications.sboms(appId, track),
    queryFn: ({ signal }) => listApplicationSBOMs(appId, track, signal),
  });
  const items = sboms.data?.items ?? [];
  const tracks = sboms.data?.tracks ?? [];
  const manyAssets = new Set(items.map((s) => s.asset_id)).size > 1;
  // The default comparison is the newest upload against the one before it.
  const fromId = items.some((s) => s.id === from) ? from : (items[1]?.id ?? '');
  const toId = items.some((s) => s.id === to) ? to : (items[0]?.id ?? '');
  const comparable = fromId !== '' && toId !== '' && fromId !== toId;

  const diff = useQuery({
    queryKey: qk.applications.sbomDiff(appId, fromId, toId),
    queryFn: ({ signal }) => getApplicationSBOMDiff(appId, fromId, toId, signal),
    enabled: comparable,
  });

  const options = items.map((s) => ({ value: s.id, label: uploadLabel(s, manyAssets) }));

  return (
    <section aria-labelledby="sbom-history-heading" className="mt-4">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h3 id="sbom-history-heading" className="m-0 text-15 font-semibold text-ink">
            Upload history
          </h3>
          <p className="m-0 text-14 text-ink-2">
            Every SBOM upload is kept until retention removes it. The newest upload of each track is always kept.
          </p>
        </div>
        {tracks.length > 1 && (
          <Select
            label="Track"
            value={track || ALL}
            onValueChange={(v) => {
              setTrack(v === ALL ? '' : v);
              setFrom('');
              setTo('');
              setInspect(null);
            }}
            options={[{ value: ALL, label: 'All tracks' }, ...tracks.map((t) => ({ value: t, label: `Track ${t}` }))]}
            className="w-48"
          />
        )}
      </div>

      <div className="mt-3">
        {sboms.isLoading ? (
          <div className="flex h-24 items-center justify-center">
            <Spinner />
          </div>
        ) : sboms.isError ? (
          <ProblemMessage problem={toProblem(sboms.error)} title="Could not load the SBOM uploads" onRetry={() => void sboms.refetch()} />
        ) : items.length === 0 ? (
          <EmptyState title="No SBOM uploads">No SBOM has been uploaded for this application yet.</EmptyState>
        ) : (
          <>
            <div className="overflow-x-auto">
              <Table aria-label="SBOM uploads">
                <THead>
                  <tr>
                    <Th>Uploaded</Th>
                    <Th>Track</Th>
                    {manyAssets && <Th>Asset</Th>}
                    <Th align="end">Packages</Th>
                    <Th>Format</Th>
                    <Th>Ingest run</Th>
                    <Th>State</Th>
                  </tr>
                </THead>
                <TBody>
                  {items.map((s) => (
                    <Tr key={s.id} className="h-10">
                      <Td className="text-14 text-ink" title={absoluteDateTime(s.created_at)}>
                        {absoluteDateTime(s.created_at)}
                      </Td>
                      <Td className="font-mono text-14 text-ink-2">{s.track}</Td>
                      {manyAssets && <Td className="text-14 text-ink-2">{s.asset}</Td>}
                      <Td align="end" className="font-mono text-14 text-ink">
                        {s.component_count}
                      </Td>
                      <Td className="text-14 text-ink-2">
                        {s.format}
                        {s.spec_version ? ` ${s.spec_version}` : ''}
                      </Td>
                      <Td className="font-mono text-14 text-ink-2">{s.ingest_run_id ? shortId(s.ingest_run_id) : 'Removed'}</Td>
                      <Td className="text-14 text-ink-2">{s.newest ? 'Current' : 'Earlier upload'}</Td>
                    </Tr>
                  ))}
                </TBody>
              </Table>
            </div>
            {sboms.data?.truncated && (
              <p className="m-0 mt-2 text-14 text-ink-2">Only the newest {items.length} uploads are listed.</p>
            )}

            <div className="mt-5 border-t border-rule pt-4">
              <h3 className="m-0 text-15 font-semibold text-ink">Compare two uploads</h3>
              {items.length < 2 ? (
                <p className="m-0 mt-1 text-14 text-ink-2">
                  Only one SBOM is held{track ? ` on track ${track}` : ''}, so there is nothing to compare yet.
                </p>
              ) : (
                <>
                  <div className="mt-2 flex flex-col gap-2 sm:flex-row sm:items-center">
                    <span className="text-14 text-ink-2">From</span>
                    <Select label="Compare from upload" value={fromId} onValueChange={setFrom} options={options} className="sm:w-96" />
                    <span className="text-14 text-ink-2">to</span>
                    <Select label="Compare to upload" value={toId} onValueChange={setTo} options={options} className="sm:w-96" />
                  </div>
                  {!comparable ? (
                    <p className="m-0 mt-2 text-14 text-ink-2">Choose two different uploads.</p>
                  ) : diff.isLoading ? (
                    <div className="flex h-16 items-center justify-center">
                      <Spinner />
                    </div>
                  ) : diff.isError ? (
                    <ProblemMessage problem={toProblem(diff.error)} title="Could not compare the uploads" onRetry={() => void diff.refetch()} />
                  ) : diff.data ? (
                    <SBOMDiffView diff={diff.data} onInspect={setInspect} />
                  ) : null}
                </>
              )}
            </div>

            {inspect && <PackageHistoryPanel appId={appId} purlBase={inspect} onClose={() => setInspect(null)} />}
          </>
        )}
      </div>
    </section>
  );
}

function SBOMDiffView({
  diff,
  onInspect,
}: {
  diff: { added: DiffComponent[]; removed: DiffComponent[]; version_changed: ComponentChange[]; license_changed: ComponentChange[]; unchanged: number };
  onInspect: (purlBase: string) => void;
}) {
  const { added, removed, version_changed: versions, license_changed: licences, unchanged } = diff;
  const nothing = added.length + removed.length + versions.length + licences.length === 0;
  return (
    <div className="mt-3">
      <p className="m-0 text-14 text-ink" data-testid="sbom-diff-summary">
        {nothing
          ? `No package changed: ${unchanged} package${unchanged === 1 ? ' is' : 's are'} the same in both uploads.`
          : `${added.length} added, ${removed.length} removed, ${versions.length} changed version, ${licences.length} changed licence, ${unchanged} unchanged.`}
      </p>
      {added.length > 0 && <ComponentTable title="Added" rows={added} onInspect={onInspect} />}
      {removed.length > 0 && <ComponentTable title="Removed" rows={removed} onInspect={onInspect} />}
      {versions.length > 0 && <ChangeTable title="Version changed" rows={versions} what="versions" onInspect={onInspect} />}
      {licences.length > 0 && <ChangeTable title="Licence changed" rows={licences} what="licenses" onInspect={onInspect} />}
    </div>
  );
}

function PackageCell({ name, purlBase, onInspect }: { name: string; purlBase: string; onInspect: (purlBase: string) => void }) {
  return (
    <div className="flex flex-col">
      <button
        type="button"
        onClick={() => onInspect(purlBase)}
        className="text-left font-mono text-14 text-accent hover:underline"
        aria-label={`History of ${name}`}
      >
        {name}
      </button>
      <span className="max-w-xs truncate text-14 text-ink-2" title={purlBase}>
        {purlBase}
      </span>
    </div>
  );
}

function ComponentTable({ title, rows, onInspect }: { title: string; rows: DiffComponent[]; onInspect: (purlBase: string) => void }) {
  return (
    <div className="mt-4">
      <h4 className="m-0 text-14 font-semibold text-ink">
        {title} ({rows.length})
      </h4>
      <div className="mt-1 overflow-x-auto">
        <Table aria-label={`${title} packages`}>
          <THead>
            <tr>
              <Th>Package</Th>
              <Th>Version</Th>
              <Th>Licence</Th>
            </tr>
          </THead>
          <TBody>
            {rows.map((c) => (
              <Tr key={c.purl_base}>
                <Td>
                  <PackageCell name={c.name} purlBase={c.purl_base} onInspect={onInspect} />
                </Td>
                <Td className="font-mono text-14 text-ink-2">{list(c.versions)}</Td>
                <Td className="font-mono text-14 text-ink-2">{list(c.licenses)}</Td>
              </Tr>
            ))}
          </TBody>
        </Table>
      </div>
    </div>
  );
}

function ChangeTable({
  title,
  rows,
  what,
  onInspect,
}: {
  title: string;
  rows: ComponentChange[];
  what: 'versions' | 'licenses';
  onInspect: (purlBase: string) => void;
}) {
  return (
    <div className="mt-4">
      <h4 className="m-0 text-14 font-semibold text-ink">
        {title} ({rows.length})
      </h4>
      <div className="mt-1 overflow-x-auto">
        <Table aria-label={`${title} packages`}>
          <THead>
            <tr>
              <Th>Package</Th>
              <Th>Before</Th>
              <Th>After</Th>
            </tr>
          </THead>
          <TBody>
            {rows.map((c) => (
              <Tr key={c.purl_base}>
                <Td>
                  <PackageCell name={c.name} purlBase={c.purl_base} onInspect={onInspect} />
                </Td>
                <Td className="font-mono text-14 text-ink-2">{list(what === 'versions' ? c.from_versions : c.from_licenses)}</Td>
                <Td className="font-mono text-14 text-ink">{list(what === 'versions' ? c.to_versions : c.to_licenses)}</Td>
              </Tr>
            ))}
          </TBody>
        </Table>
      </div>
    </div>
  );
}

/** One sentence: when a package was first and last seen in the application's SBOMs, and whether it is there now. */
export function ApplicationPackageSeen({ appId, purlBase }: { appId: string; purlBase: string }) {
  const h = useQuery({
    queryKey: qk.applications.componentHistory(appId, purlBase),
    queryFn: ({ signal }) => getComponentHistory(appId, purlBase, signal),
    retry: false,
  });
  if (h.isLoading) return <p className="m-0 text-14 text-ink-2">Reading the package's history…</p>;
  if (h.isError || !h.data) return <p className="m-0 text-14 text-ink-2">The package's history could not be read.</p>;
  return <p className="m-0 text-14 text-ink-2" data-testid="package-seen">{seenSentence(h.data)}</p>;
}

function seenSentence(h: { first_seen: string | null; last_seen: string | null; present: boolean; oldest_held: string | null }): string {
  if (!h.first_seen || !h.last_seen) return 'No SBOM held for this application lists this package.';
  // When the first sighting is the oldest SBOM still held, retention may have removed earlier ones.
  const first = h.first_seen === h.oldest_held ? `on or before ${absoluteDate(h.first_seen)}` : absoluteDate(h.first_seen);
  const now = h.present ? 'It is in the current SBOM.' : 'It is not in the current SBOM.';
  return `First seen ${first}, last seen ${absoluteDate(h.last_seen)} (${relativeDays(h.last_seen)}). ${now}`;
}

function PackageHistoryPanel({ appId, purlBase, onClose }: { appId: string; purlBase: string; onClose: () => void }) {
  const h = useQuery({
    queryKey: qk.applications.componentHistory(appId, purlBase),
    queryFn: ({ signal }) => getComponentHistory(appId, purlBase, signal),
    retry: false,
  });
  return (
    <section aria-labelledby="package-history-heading" className="mt-5 border-t border-rule pt-4">
      <div className="flex items-center justify-between gap-2">
        <h3 id="package-history-heading" className="m-0 text-15 font-semibold text-ink">
          History of <span className="font-mono">{h.data?.name || purlBase}</span>
        </h3>
        <Button variant="secondary" className="h-7 px-2 text-14" onClick={onClose}>
          Close history
        </Button>
      </div>
      <p className="m-0 font-mono text-14 text-ink-2">{purlBase}</p>
      {h.isLoading ? (
        <div className="flex h-16 items-center justify-center">
          <Spinner />
        </div>
      ) : h.isError || !h.data ? (
        <ProblemMessage problem={toProblem(h.error)} title="Could not read the history of the package" onRetry={() => void h.refetch()} />
      ) : (
        <>
          <p className="m-0 mt-2 text-14 text-ink">{seenSentence(h.data)}</p>
          <p className="m-0 text-14 text-ink-2">
            Read from {h.data.sboms_held} SBOM{h.data.sboms_held === 1 ? '' : 's'} held
            {h.data.oldest_held ? `, the oldest from ${absoluteDate(h.data.oldest_held)}` : ''}.
          </p>
          {h.data.versions.length > 0 && (
            <div className="mt-2 overflow-x-auto">
              <Table aria-label={`Versions of ${h.data.name || purlBase}`}>
                <THead>
                  <tr>
                    <Th>Version</Th>
                    <Th>First seen</Th>
                    <Th>Last seen</Th>
                    <Th align="end">Uploads</Th>
                    <Th>Tracks</Th>
                  </tr>
                </THead>
                <TBody>
                  {h.data.versions.map((v) => (
                    <Tr key={v.version}>
                      <Td className="font-mono text-14 text-ink">{v.version || 'No version given'}</Td>
                      <Td className="text-14 text-ink-2">{absoluteDate(v.first_seen)}</Td>
                      <Td className="text-14 text-ink-2">{absoluteDate(v.last_seen)}</Td>
                      <Td align="end" className="font-mono text-14 text-ink-2">
                        {v.sboms}
                      </Td>
                      <Td className="font-mono text-14 text-ink-2">{v.tracks.join(', ')}</Td>
                    </Tr>
                  ))}
                </TBody>
              </Table>
            </div>
          )}
        </>
      )}
    </section>
  );
}
