import { useId, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { listApplications, listParsers, qk, toProblem, uploadReport } from '@/api';
import { Button, Dialog, DialogClose, DialogContent, Input, ProblemMessage, useToast } from '@/components';
import { useAccess } from '@/app/useAccess';
import { cn } from '@/lib/cn';

/** The value of the application select that means "a new one": the name is then typed. */
const NEW_APP = '__new__';

/** A slug as the server reads it: lower-case letters, digits and hyphens. */
const toSlug = (s: string) => s.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 63);

export interface UploadDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

export function UploadDialog({ open, onOpenChange }: UploadDialogProps) {
  const { t } = useTranslation();
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      {open && (
        <DialogContent title={t('ingestion.uploadTitle')} description={t('ingestion.uploadDescription')} closeLabel={t('common.close')}>
          <UploadForm onDone={() => onOpenChange(false)} />
        </DialogContent>
      )}
    </Dialog>
  );
}

function UploadForm({ onDone }: { onDone: () => void }) {
  const { t } = useTranslation();
  const toast = useToast();
  const qc = useQueryClient();
  const { can } = useAccess();
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [file, setFile] = useState<File | null>(null);
  const [format, setFormat] = useState('');
  const [app, setApp] = useState('');
  const [newName, setNewName] = useState('');
  const [track, setTrack] = useState('main');
  const [isDragging, setIsDragging] = useState(false);

  const ids = {
    file: useId(),
    format: useId(),
    app: useId(),
    newApp: useId(),
    track: useId(),
  };

  const parsersQuery = useQuery({
    queryKey: qk.parsers.list(),
    queryFn: ({ signal }) => listParsers(signal),
  });
  const parsers = parsersQuery.data ?? [];

  const appsQuery = useQuery({
    queryKey: qk.applications.list(),
    queryFn: ({ signal }) => listApplications(signal),
    staleTime: 60_000,
  });
  const accessibleApps = (appsQuery.data ?? []).filter((a) => can(a.id, 'reports.upload'));
  const mayCreate = can(undefined, 'applications.create');
  const creating = app === NEW_APP;
  const newSlug = toSlug(newName);

  const mutation = useMutation({
    mutationFn: () => {
      if (!file) throw new Error('No file selected');
      return uploadReport(file, {
        application: (creating ? newSlug : app.trim()) || undefined,
        // An application chosen from the list must exist (false); a new one is made on purpose (true).
        createApplication: creating ? true : app.trim() ? false : undefined,
        track: track.trim() || undefined,
        format: format || undefined,
      });
    },
    onSuccess: (res) => {
      void qc.invalidateQueries({ queryKey: qk.runs.all() });
      void qc.invalidateQueries({ queryKey: qk.applications.list() });
      toast.info(res.applicationCreated ? t('ingestion.uploadCreated', { slug: res.application }) : t('ingestion.uploadSuccess'));
      for (const w of res.warnings ?? []) toast.info(w);
      onDone();
    },
  });

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      setFile(e.dataTransfer.files[0]!);
    }
  };

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        if (file) mutation.mutate();
      }}
      className="flex flex-col gap-4"
    >
      <div>
        <label htmlFor={ids.file} className="mb-1 block text-14 font-medium text-ink">
          {t('ingestion.uploadFileLabel')}
        </label>
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={handleDrop}
          onClick={() => fileInputRef.current?.click()}
          className={cn(
            'relative flex cursor-pointer flex-col items-center justify-center rounded-ctl border-2 border-dashed p-6 text-center transition-colors',
            'has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-accent',
            isDragging ? 'border-accent bg-accent/5' : 'border-rule hover:border-ink-2',
            file && 'border-solid border-rule bg-surface',
          )}
        >
          <input
            ref={fileInputRef}
            id={ids.file}
            type="file"
            className="sr-only" // not hidden: the Tab key has to reach it
            accept=".json,.sarif,.xml,.spdx"
            onChange={(e) => {
              if (e.target.files && e.target.files.length > 0) {
                setFile(e.target.files[0]!);
              }
            }}
          />
          {file ? (
            <div className="flex flex-col items-center gap-1">
              <span className="font-medium text-ink">{file.name}</span>
              <span className="text-14 text-ink-2">{(file.size / 1024).toFixed(1)} KB</span>
            </div>
          ) : (
            <span className="text-15 text-ink-2">{t('ingestion.uploadDropZone')}</span>
          )}
        </div>
      </div>

      <div>
        <label htmlFor={ids.format} className="mb-1 block text-14 font-medium text-ink">
          {t('ingestion.uploadFormat')}
        </label>
        <select
          id={ids.format}
          value={format}
          onChange={(e) => setFormat(e.target.value)}
          className="h-8 w-full rounded-ctl border border-rule bg-surface px-2.5 text-15 text-ink focus:border-accent focus:outline-none"
        >
          <option value="">{t('ingestion.uploadFormatAuto')}</option>
          {parsers.map((p) => {
            const cleanId = p.id.replace(/^cluster:(sbom-)?/, '');
            const isCustom = p.origin === 'tenant' || p.support_level === 'community';
            return (
              <option key={p.id} value={cleanId} disabled={!!p.unavailable} title={p.unavailable}>
                {p.name}{isCustom ? ` (${p.support_level}: ${p.id})` : ''}{p.unavailable ? ` (${t('ingestion.parserCannotRun')})` : ''}
              </option>
            );
          })}
        </select>
        <p className="mt-1 text-14 text-ink-2">
          {t('ingestion.uploadFormatHelp')}
        </p>
      </div>

      <div>
        <label htmlFor={ids.app} className="mb-1 block text-14 font-medium text-ink">
          {t('ingestion.uploadApplication')}
        </label>
        <select
          id={ids.app}
          value={app}
          onChange={(e) => setApp(e.target.value)}
          className="h-8 w-full rounded-ctl border border-rule bg-surface px-2.5 text-15 text-ink focus:border-accent focus:outline-none"
        >
          <option value="">{t('ingestion.uploadChooseApplication')}</option>
          {accessibleApps.map((a) => (
            <option key={a.id} value={a.slug || a.id}>
              {a.name} ({a.slug || a.id})
            </option>
          ))}
          {mayCreate && <option value={NEW_APP}>{t('ingestion.uploadNewApplication')}</option>}
        </select>
        {creating && (
          <div className="mt-2">
            <label htmlFor={ids.newApp} className="mb-1 block text-14 font-medium text-ink">{t('ingestion.uploadNewApplicationName')}</label>
            <Input id={ids.newApp} value={newName} onChange={(e) => setNewName(e.target.value)} placeholder={t('ingestion.uploadApplicationPlaceholder')} />
            <p className="mt-1 text-14 text-ink-2">{newSlug ? t('ingestion.uploadNewApplicationHint', { slug: newSlug }) : t('ingestion.uploadNewApplicationEmpty')}</p>
          </div>
        )}
        {(appsQuery.isError || parsersQuery.isError) && (
          <p role="alert" className="mt-1 text-14 text-critical">{t('ingestion.uploadListFailed')}</p>
        )}
        {accessibleApps.length === 0 && !appsQuery.isLoading && !appsQuery.isError && (
          <p className="mt-1 text-14 text-critical">{t('ingestion.noAccessibleApps')}</p>
        )}
      </div>

      <div>
        <label htmlFor={ids.track} className="mb-1 block text-14 font-medium text-ink">
          {t('ingestion.uploadTrack')}
        </label>
        <Input
          id={ids.track}
          value={track}
          onChange={(e) => setTrack(e.target.value)}
          placeholder={t('ingestion.uploadTrackPlaceholder')}
        />
      </div>

      {mutation.isError && (
        <ProblemMessage problem={toProblem(mutation.error)} title={t('common.error')} />
      )}

      <div className="flex items-center justify-end gap-2 border-t border-rule pt-4">
        <DialogClose asChild>
          <Button type="button" variant="ghost">
            {t('common.cancel')}
          </Button>
        </DialogClose>
        <Button type="submit" variant="primary" loading={mutation.isPending} disabled={!file || mutation.isPending || (creating && !newSlug)}>
          {mutation.isPending ? t('ingestion.uploadUploading') : t('ingestion.uploadSubmit')}
        </Button>
      </div>
    </form>
  );
}
