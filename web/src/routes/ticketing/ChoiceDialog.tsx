import { useQuery } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { lookupTrackerChoices, qk, toProblem } from '@/api';
import type { TrackerChoice, TrackerScreenKind } from '@/api/types';
import { Button, Dialog, DialogContent, SearchField, Spinner } from '@/components';

/** Chooses the counterpart of one value from what the platform has. Nobody types a key. */
export function ChoiceDialog({ name, kind, source, suggested, saving, error, onChoose, onClose }: {
  name: string;
  kind: TrackerScreenKind;
  source: string;
  suggested: TrackerChoice[];
  saving: boolean;
  error?: string;
  /** Nothing: nobody, or none. */
  onChoose: (c?: TrackerChoice) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [text, setText] = useState('');
  const [search, setSearch] = useState('');
  useEffect(() => {
    const h = setTimeout(() => setSearch(text.trim()), 300);
    return () => clearTimeout(h);
  }, [text]);
  // A list of all the people of a company helps nobody: they are searched for.
  const waits = kind.kind === 'person' && search === '';
  const q = useQuery({
    queryKey: qk.tickets.lookup(name, kind.kind, search),
    queryFn: ({ signal }) => lookupTrackerChoices(name, kind.kind, search, signal),
    enabled: !waits,
  });
  const choices = waits ? suggested : (q.data?.choices ?? []);

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent title={t('ticketing.screen.chooseTitle', { what: kind.title, value: kind.kind === 'severity' ? t(`ticketing.screen.severity.${source}`, { defaultValue: source }) : source })} closeLabel={t('common.close')}>
        <SearchField autoFocus aria-label={t('ticketing.screen.search', { what: kind.title })} placeholder={t('ticketing.screen.search', { what: kind.title })} value={text} onChange={(e) => setText(e.target.value)} />
        {error && <p role="alert" className="m-0 mt-2 text-15 text-critical">{error}</p>}
        <div className="mt-3 min-h-[180px] text-15" aria-live="polite">
          {!waits && q.isPending ? (
            <p className="m-0 flex items-center gap-2 text-ink-2"><Spinner size={14} /> {t('ticketing.screen.asking')}</p>
          ) : !waits && q.isError ? (
            <p role="alert" className="m-0 break-words text-critical">{toProblem(q.error).detail ?? t('ticketing.screen.askFailed')}</p>
          ) : choices.length === 0 ? (
            <p className="m-0 text-ink-2">{t(waits ? 'ticketing.screen.typeName' : 'ticketing.screen.nothingFound')}</p>
          ) : (
            <ul className="m-0 list-none border-t border-rule p-0">
              {choices.map((c) => (
                <li key={c.id} className="border-b border-rule">
                  <button type="button" disabled={saving} onClick={() => onChoose(c)} className="block w-full px-2 py-2 text-start hover:bg-chrome disabled:opacity-60">
                    <span className="block break-words font-medium text-ink">{c.name}</span>
                    {c.hint && c.hint !== c.name && <span className="block break-words text-14 text-ink-2">{c.hint}</span>}
                  </button>
                </li>
              ))}
            </ul>
          )}
          {!waits && q.data?.more && <p className="m-0 mt-2 text-ink-2">{t('ticketing.screen.narrow')}</p>}
        </div>
        <div className="mt-3 border-t border-rule pt-3">
          <Button loading={saving} onClick={() => onChoose()}>{t(kind.kind === 'person' ? 'ticketing.screen.chooseNobody' : 'ticketing.screen.chooseNothing')}</Button>
          {kind.when_empty && <p className="m-0 mt-1 text-14 text-ink-2">{kind.when_empty}</p>}
        </div>
      </DialogContent>
    </Dialog>
  );
}
