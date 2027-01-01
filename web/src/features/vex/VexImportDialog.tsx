import { useId, useRef, useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { importVEX, qk, toProblem } from '@/api';
import type { ApplicationPage, VEXImportReport, VEXRejection } from '@/api/types';
import { Button, Dialog, DialogClose, DialogContent, ProblemMessage, Spinner } from '@/components';
import { cn } from '@/lib/cn';
import { formatBytes } from '@/lib/format';

/** The largest document the server takes (vex.MaxDocument). */
const MAX_BYTES = 16 * 1024 * 1024;
/** How many findings or statements that were not used are listed. */
const LISTED = 100;
const FORMATS: Record<string, string> = { openvex: 'OpenVEX', cyclonedx: 'CycloneDX VEX' };

export interface VexImportDialogProps {
  app: Pick<ApplicationPage, 'id' | 'name'>;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

/** Take decisions about an application's findings from a VEX file: first what it would change, then the change (docs/16 D277). */
export function VexImportDialog({ app, open, onOpenChange }: VexImportDialogProps) {
  const { t } = useTranslation();
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      {open && (
        <DialogContent title={t('vexImport.title')} description={t('vexImport.description', { app: app.name })} closeLabel={t('common.close')} className="w-[640px]">
          <ImportForm app={app} />
        </DialogContent>
      )}
    </Dialog>
  );
}

interface Chosen {
  name: string;
  /** The bytes as they were when the file was chosen: what is applied is what was checked, whatever happens to the file. */
  document: Blob;
}

function ImportForm({ app }: { app: VexImportDialogProps['app'] }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const input = useRef<HTMLInputElement>(null);
  const pickSeq = useRef(0);
  const [readingFile, setReadingFile] = useState(false);
  const fileId = useId();
  const [refused, setRefused] = useState('');
  const [dragging, setDragging] = useState(false);

  const preview = useMutation({ mutationFn: (c: Chosen) => importVEX(app.id, c.document, true) });
  const apply = useMutation({
    mutationFn: (c: Chosen) => importVEX(app.id, c.document, false),
    onSettled: () => { // also after a failure: some findings may be changed
      void qc.invalidateQueries({ queryKey: qk.findings.all() });
      void qc.invalidateQueries({ queryKey: qk.applications.all() });
    },
  });

  const choose = async (file: File | undefined) => {
    if (!file) return;
    const seq = ++pickSeq.current;
    preview.reset();
    apply.reset();
    setRefused('');
    if (file.size > MAX_BYTES) {
      setReadingFile(false);
      setRefused(t('vexImport.tooLarge', { name: file.name, size: formatBytes(file.size), max: formatBytes(MAX_BYTES) }));
      return;
    }
    setReadingFile(true);
    let document: Blob;
    try {
      document = new Blob([await file.arrayBuffer()]);
    } catch {
      if (seq !== pickSeq.current) return;
      setReadingFile(false);
      setRefused(t('vexImport.unreadable', { name: file.name }));
      return;
    }
    if (seq !== pickSeq.current) return;
    setReadingFile(false);
    preview.mutate({ name: file.name, document });
  };

  const chosen = preview.variables;
  const report = apply.data ?? preview.data;
  const busy = readingFile || preview.isPending || apply.isPending;
  const count = preview.data?.applied ?? 0;

  return (
    <div className="flex flex-col gap-4">
      <input
        ref={input}
        id={fileId}
        type="file"
        disabled={busy}
        className="hidden"
        aria-label={t('vexImport.file')}
        accept=".json,.vex,application/json"
        onChange={(e) => {
          void choose(e.target.files?.[0]);
          e.target.value = ''; // the same file can be chosen again after it was corrected
        }}
      />

      {!report && !busy && (
        <div
          onDragOver={(e) => { if (busy) return; e.preventDefault(); setDragging(true); }}
          onDragLeave={() => setDragging(false)}
          onDrop={(e) => { e.preventDefault(); setDragging(false); if (!busy) void choose(e.dataTransfer.files[0]); }}
          className={cn('flex flex-col items-center gap-2 rounded-ctl border-2 border-dashed p-6 text-center', dragging ? 'border-accent' : 'border-rule')}
        >
          <Button disabled={busy} onClick={() => input.current?.click()}>{t('vexImport.choose')}</Button>
          <span className="text-15 text-ink-2">{t('vexImport.drop', { max: formatBytes(MAX_BYTES) })}</span>
        </div>
      )}

      {refused && <p role="alert" className="m-0 text-15 text-critical">{refused}</p>}
      {preview.isError && <ProblemMessage problem={toProblem(preview.error)} title={t('vexImport.readFailed')} />}
      {preview.isPending && (
        <p role="status" className="m-0 flex items-center gap-2 text-15 text-ink-2"><Spinner />{t('vexImport.reading', { name: chosen?.name })}</p>
      )}

      {report && chosen && <Report report={report} name={chosen.name} />}

      {apply.isError && (
        <div className="flex flex-col gap-1">
          <ProblemMessage problem={toProblem(apply.error)} title={t('vexImport.applyFailed')} />
          <p className="m-0 text-15 text-ink-2">{t('vexImport.applyFailedHelp')}</p>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-end gap-2 border-t border-rule pt-4">
        {apply.isSuccess ? (
          <DialogClose asChild><Button variant="primary">{t('vexImport.done')}</Button></DialogClose>
        ) : (
          <>
            {preview.isSuccess && <Button variant="ghost" disabled={busy} onClick={() => input.current?.click()} className="me-auto">{t('vexImport.chooseOther')}</Button>}
            <DialogClose asChild><Button variant="ghost">{t('common.cancel')}</Button></DialogClose>
            {preview.isSuccess && count > 0 && (
              <Button variant="primary" loading={apply.isPending} disabled={busy} onClick={() => chosen && apply.mutate(chosen)}>{t('vexImport.apply', { count })}</Button>
            )}
          </>
        )}
      </div>
    </div>
  );
}

const packageText = (p: { package: string; version?: string }) => [p.package, p.version].filter(Boolean).join(' ');

/** What the file would change or did change, and everything in it that changes nothing, with the reason. */
function Report({ report: r, name }: { report: VEXImportReport; name: string }) {
  const { t } = useTranslation();
  const state = (s: string) => t(`state.${s}`, { defaultValue: s });
  const headline = r.dry_run
    ? r.applied > 0 ? t('vexImport.would', { count: r.applied }) : t('vexImport.wouldNone')
    : r.applied > 0 ? t('vexImport.did', { count: r.applied }) : t('vexImport.didNone');
  const change = (c: VEXImportReport['changes'][number]) => {
    const text = t(r.dry_run ? 'vexImport.becomes' : 'vexImport.was', { from: state(c.from), to: state(c.to) });
    return c.justification ? t('vexImport.because', { change: text, reason: t(`triage.justifications.${c.justification}`, { defaultValue: c.justification }) }) : text;
  };
  return (
    <div className="flex flex-col gap-3">
      <div role="status">
        <p className="m-0 text-18 font-semibold text-ink">{headline}</p>
        <p className="m-0 break-words text-15 text-ink-2">{t('vexImport.from', { name, format: FORMATS[r.format] ?? r.format, count: r.statements })}</p>
      </div>
      {r.changes.length > 0 && (
        <>
          <ul aria-label={t('vexImport.changesList')} tabIndex={0} className="m-0 max-h-[40vh] list-none divide-y divide-rule overflow-y-auto rounded-ctl border border-rule p-0">
            {r.changes.map((c) => (
              <Line key={c.finding_id} what={t('vexImport.in', { vulnerability: c.vulnerability, package: packageText(c) })} why={change(c)} />
            ))}
          </ul>
          {r.applied > r.changes.length && <p className="m-0 text-15 text-ink-2">{t('vexImport.firstOf', { shown: r.changes.length, total: r.applied })}</p>}
        </>
      )}
      {r.unchanged > 0 && <p className="m-0 text-15 text-ink">{t('vexImport.unchanged', { count: r.unchanged })}</p>}
      {r.stale > 0 && <p className="m-0 text-15 text-ink">{t('vexImport.stale', { count: r.stale })}</p>}
      <NotUsed title={t('vexImport.failed', { count: r.failed.length })} open lines={r.failed.map((f) => ({ what: t('vexImport.in', { vulnerability: f.vulnerability, package: packageText(f) }), why: f.error }))} />
      <NotUsed title={t('vexImport.rejected', { count: r.rejected.length })} open lines={r.rejected.map((s) => ({ what: statementText(s, t('vexImport.noVulnerability')), why: s.reason }))} />
      <NotUsed title={t('vexImport.unmatched', { count: r.unmatched.length })} lines={r.unmatched.map((s) => ({ what: statementText(s, t('vexImport.noVulnerability')) }))} />
    </div>
  );
}

const statementText = (s: VEXRejection, none: string) => [s.vulnerability || none, ...(s.packages ?? [])].join(', ');

function Line({ what, why }: { what: string; why?: string }) {
  return (
    <li className="px-3 py-2">
      <span className="block break-words text-15 text-ink">{what}</span>
      {why && <span className="block break-words text-14 text-ink-2">{why}</span>}
    </li>
  );
}

function NotUsed({ title, lines, open }: { title: string; lines: { what: string; why?: string }[]; open?: boolean }) {
  const { t } = useTranslation();
  if (lines.length === 0) return null;
  return (
    <details open={open} className="rounded-ctl border border-rule">
      <summary className="cursor-pointer px-3 py-2 text-15 font-medium text-ink">{title}</summary>
      <ul className="m-0 list-none divide-y divide-rule border-t border-rule p-0">
        {lines.slice(0, LISTED).map((l, i) => <Line key={i} {...l} />)}
      </ul>
      {lines.length > LISTED && <p className="m-0 border-t border-rule px-3 py-2 text-15 text-ink-2">{t('vexImport.firstOf', { shown: LISTED, total: lines.length })}</p>}
    </details>
  );
}
