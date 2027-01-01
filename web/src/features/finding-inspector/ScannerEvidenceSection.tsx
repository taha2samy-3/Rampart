import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { getFinding, qk, toProblem } from '@/api';
import type { Finding, Occurrence } from '@/api/types';
import { Button, MarkdownView, ProblemMessage, Spinner } from '@/components';
import { absoluteDate } from '@/lib/format';
import { locationOf } from '@/lib/location';

function formatLabel(key: string): string {
  // Convert camelCase or snake_case to Title Case
  const clean = key.replace(/_/g, ' ').replace(/([a-z])([A-Z])/g, '$1 $2');
  return clean.charAt(0).toUpperCase() + clean.slice(1);
}

function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = () => {
    void navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <Button
      variant="secondary"
      onClick={handleCopy}
      className="h-5 px-1.5 text-14 leading-none"
      title="Copy to clipboard"
    >
      {copied ? 'Copied' : label}
    </Button>
  );
}

function AttributeValue({ value }: { value: unknown }) {
  if (value === null || value === undefined) return <span className="text-ink-2">null</span>;

  if (typeof value === 'boolean') {
    return (
      <span className="text-14">{value ? 'Yes' : 'No'}</span>
    );
  }

  if (typeof value === 'number') {
    return <span className="font-mono text-14 tnum">{value}</span>;
  }

  if (typeof value === 'string') {
    const trimmed = value.trim();

    // Safe Web Link
    if (/^https?:\/\//i.test(trimmed)) {
      return (
        <a
          href={trimmed}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1 font-mono text-14 text-accent hover:underline [overflow-wrap:anywhere]"
        >
          {trimmed}
          <span aria-hidden="true" className="text-14">↗</span>
        </a>
      );
    }

    // Email link
    if (/^[^\s@:/]+@[^\s@:/]+\.[^\s@:/]+$/.test(trimmed)) { // not a package URL, which has an @ too
      return (
        <a href={`mailto:${trimmed}`} className="font-mono text-14 text-accent hover:underline">
          {trimmed}
        </a>
      );
    }

    // Long multi-line text / markdown / code
    if (trimmed.includes('\n') || trimmed.length > 120) {
      return (
        <div className="mt-1 rounded border border-rule bg-chrome p-2 text-14">
          <MarkdownView content={trimmed} />
        </div>
      );
    }

    // Hash, commit SHA, PURL, ARN, or hex string -> mono with copy
    if (
      /^[a-f0-9]{32,64}$/i.test(trimmed) ||
      trimmed.startsWith('sha256:') ||
      trimmed.startsWith('pkg:') ||
      trimmed.startsWith('arn:') ||
      trimmed.startsWith('cve-') ||
      trimmed.startsWith('ghsa-')
    ) {
      return (
        <div className="flex items-center gap-2">
          <span className="font-mono text-14 text-ink [overflow-wrap:anywhere]">{trimmed}</span>
          <CopyButton text={trimmed} />
        </div>
      );
    }

    return <span className="text-14 [overflow-wrap:anywhere]">{trimmed}</span>;
  }

  if (typeof value === 'object') {
    const jsonStr = JSON.stringify(value, null, 2);
    return (
      <div className="mt-1">
        <pre className="max-h-32 overflow-auto rounded border border-rule bg-chrome p-1.5 font-mono text-14 text-ink-2">
          {jsonStr}
        </pre>
      </div>
    );
  }

  return <span className="text-14">{String(value)}</span>;
}

/**
 * What each scanner reported for a finding. The occurrences come with the finding itself (GET /api/v1/findings/{id}),
 * so this reads the same query as the finding page (one request, shared through the cache) and takes the
 * occurrences from it. A caller that already holds them passes `occurrences` and nothing is fetched.
 */
export function ScannerEvidenceSection({ finding, occurrences: given }: { finding: Finding; occurrences?: Occurrence[] }) {
  const { t } = useTranslation();
  const [selectedIdx, setSelectedIdx] = useState(0);

  const q = useQuery({
    queryKey: qk.findings.one(finding.id),
    queryFn: ({ signal }) => getFinding(finding.id, signal),
    select: (d) => d.occurrences ?? [],
    enabled: given === undefined,
    retry: false,
  });

  const occurrences = given ?? q.data ?? [];
  if (given === undefined && q.isError) {
    return (
      <div className="mt-4">
        <ProblemMessage problem={toProblem(q.error)} title="The scanner evidence could not be loaded" onRetry={() => void q.refetch()} />
      </div>
    );
  }
  if (given === undefined && q.isPending) {
    return (
      <div className="mt-4 flex items-center gap-2 text-14 text-ink-2">
        <Spinner size={14} />
        <span>Loading scanner evidence...</span>
      </div>
    );
  }

  if (occurrences.length === 0) {
    return <p className="mt-4 text-14 text-ink-2">No scanner occurrence is stored for this finding.</p>;
  }

  const activeOcc = occurrences[selectedIdx] ?? occurrences[0];
  if (!activeOcc) return null;

  const normalized = (activeOcc.normalized && typeof activeOcc.normalized === 'object' ? activeOcc.normalized : {}) as Record<string, unknown>;
  const raw = activeOcc.raw;
  const occLoc = locationOf(activeOcc.location);
  const isSecret = finding.category === 'secret';
  const occLines = occLoc.start_line
    ? occLoc.end_line && occLoc.end_line !== occLoc.start_line
      ? t('evidence.linesRange', { from: occLoc.start_line, to: occLoc.end_line })
      : String(occLoc.start_line)
    : '';
  const occLocRows: [string, React.ReactNode][] = [];
  if (occLoc.file_path) occLocRows.push([t('evidence.file'), <span key="f" className="font-mono text-14">{occLoc.file_path}</span>]);
  if (occLines) occLocRows.push([t('evidence.lines'), occLines]);
  if (occLoc.start_column) occLocRows.push([t('evidence.column'), String(occLoc.start_column)]);
  if (occLoc.logical_location) occLocRows.push([t('evidence.in'), <span key="i" className="font-mono text-14">{occLoc.logical_location}</span>]);
  if (occLoc.purl) occLocRows.push(['Package', <span key="purl" className="font-mono text-14">{occLoc.purl}</span>]);
  else if (occLoc.component_name) {
    occLocRows.push([
      'Package',
      <span key="pkg" className="font-mono text-14">{occLoc.installed_version ? `${occLoc.component_name} ${occLoc.installed_version}` : occLoc.component_name}</span>,
    ]);
  }
  if (occLoc.manifest_path) occLocRows.push([t('evidence.manifest'), <span key="m" className="font-mono text-14">{occLoc.manifest_path}</span>]);
  if (occLoc.url) occLocRows.push([t('evidence.address'), <span key="u" className="font-mono text-14">{occLoc.url}</span>]);
  if (occLoc.method) occLocRows.push([t('evidence.method'), occLoc.method]);
  if (occLoc.param) occLocRows.push([t('evidence.parameter'), <span key="p" className="font-mono text-14">{occLoc.param}</span>]);
  if (occLoc.resource_address || occLoc.resource_key) {
    occLocRows.push([t('evidence.resource'), <span key="r" className="font-mono text-14">{occLoc.resource_address || occLoc.resource_key}</span>]);
  }
  if (occLoc.resource_type) occLocRows.push([t('evidence.resourceType'), occLoc.resource_type]);
  if (occLoc.image) occLocRows.push([t('evidence.image'), <span key="im" className="font-mono text-14">{occLoc.image}</span>]);
  const occSnippet = !isSecret ? occLoc.snippet : undefined;

  // Suppress normalized location fields only when their occurrence-level equivalent is shown above.
  const ignoredKeys = new Set([
    'description', 'rule_id', 'ruleid', 'secret_value', 'secret',
  ]);
  if (occLoc.file_path) {
    ignoredKeys.add('file');
    ignoredKeys.add('file_path');
    ignoredKeys.add('filepath');
  }
  if (occLines) {
    ignoredKeys.add('start_line');
    ignoredKeys.add('startline');
    ignoredKeys.add('end_line');
    ignoredKeys.add('endline');
  }
  if (occLoc.start_column) {
    ignoredKeys.add('start_column');
    ignoredKeys.add('startcolumn');
    ignoredKeys.add('end_column');
    ignoredKeys.add('endcolumn');
  }
  if (occSnippet || isSecret) ignoredKeys.add('snippet');

  const attributes = Object.entries(normalized).filter(
    ([k, v]) => !ignoredKeys.has(k.toLowerCase()) && v !== null && v !== undefined && v !== ''
  );

  const rawJsonString = raw ? (typeof raw === 'string' ? raw : JSON.stringify(raw, null, 2)) : JSON.stringify(normalized, null, 2);

  return (
    <section className="mt-5 border-t border-rule pt-4" aria-labelledby="scanner-evidence-title">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <h3 id="scanner-evidence-title" className="text-15 font-semibold text-ink">
          Scanner evidence
        </h3>
        {occurrences.length > 1 && (
          <div className="flex items-center gap-1">
            {occurrences.map((occ, idx) => (
              <button
                key={occ.id || idx}
                type="button"
                aria-pressed={idx === selectedIdx}
                onClick={() => setSelectedIdx(idx)}
                className={`rounded-ctl border px-2 py-0.5 text-14 font-medium ${
                  idx === selectedIdx
                    ? 'border-accent bg-accent text-accent-contrast'
                    : 'border-rule bg-surface text-ink-2 hover:bg-chrome hover:text-ink'
                }`}
              >
                {occ.scanner_name || occ.scanner_family}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Scanner metadata strip */}
      <div className="mb-3 border-y border-rule py-2 text-14">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <span className="font-semibold text-ink">{activeOcc.scanner_name || activeOcc.scanner_family}</span>
            {activeOcc.scanner_version && (
              <span className="font-mono text-14 text-ink-2">v{activeOcc.scanner_version}</span>
            )}
            {activeOcc.tool_severity && (
              <span className="text-14 text-ink-2">Scanner severity {activeOcc.tool_severity.toLowerCase()}</span>
            )}
          </div>
          <div className="text-14 text-ink-2">
            Last seen: {absoluteDate(activeOcc.last_seen || activeOcc.first_seen)}
          </div>
        </div>

        {activeOcc.tool_record_id && (
          <div className="mt-1.5 flex items-center gap-2 border-t border-rule/50 pt-1 text-14 text-ink-2">
            <span className="font-medium">Record ID:</span>
            <span className="font-mono text-ink [overflow-wrap:anywhere]">{activeOcc.tool_record_id}</span>
            <CopyButton text={activeOcc.tool_record_id} />
          </div>
        )}
      </div>

      {/* Occurrence-specific location */}
      {(occLocRows.length > 0 || occSnippet) && (
        <div className="mb-3">
          {occLocRows.length > 0 && (
            <dl className="m-0 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-14">
              {occLocRows.map(([label, value]) => (
                <React.Fragment key={label}>
                  <dt className="font-medium text-ink-2">{label}</dt>
                  <dd className="m-0 min-w-0 [overflow-wrap:anywhere]">{value}</dd>
                </React.Fragment>
              ))}
            </dl>
          )}
          {occSnippet && (
            <pre className="m-0 mt-2 max-h-40 overflow-auto border border-rule bg-chrome p-2 font-mono text-14">
              {occSnippet}
            </pre>
          )}
        </div>
      )}

      {/* Extracted Attributes Key-Value Grid */}
      {attributes.length > 0 && (
        <dl className="m-0 mb-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-15">
          {attributes.map(([key, val]) => (
            <React.Fragment key={key}>
              <dt className="text-14 font-medium text-ink-2">{formatLabel(key)}</dt>
              <dd className="m-0 min-w-0">
                <AttributeValue value={val} />
              </dd>
            </React.Fragment>
          ))}
        </dl>
      )}

      {/* Collapsible Raw Scanner Payload Viewer */}
      {rawJsonString && rawJsonString !== '{}' && (
        <details className="group mt-3 border border-rule bg-surface">
          <summary className="flex cursor-pointer items-center justify-between px-3 py-1.5 text-14 font-medium text-ink-2 select-none hover:text-ink">
            <span>Raw scanner record (JSON)</span>
            <span className="text-14 text-ink-2 group-open:rotate-180 transition-transform">▼</span>
          </summary>
          <div className="border-t border-rule p-2">
            <div className="mb-2 flex justify-end">
              <CopyButton text={rawJsonString} label="Copy raw JSON" />
            </div>
            <pre className="m-0 max-h-56 overflow-auto bg-chrome p-2 font-mono text-14 text-ink leading-relaxed">
              {rawJsonString}
            </pre>
          </div>
        </details>
      )}
    </section>
  );
}
