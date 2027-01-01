import { useQuery } from '@tanstack/react-query';
import { useEffect, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { lookupTrackerChoices, qk, toProblem } from '@/api';
import type { ActionField, PageAction, TrackerChoice } from '@/api/types';
import { Button, Dialog, DialogContent, Input, SearchField, Spinner } from '@/components';

const box = 'rounded-ctl border border-rule bg-surface px-2.5 text-15 text-ink';

/** The form of an action of a container. Which fields it has, the container says; what they mean, only it knows. */
export function ActionDialog({ name, action, about, saving, error, onSend, onClose }: {
  name: string;
  action: PageAction;
  /** The row it is about. */
  about?: string;
  saving: boolean;
  error?: string;
  onSend: (values: Record<string, string>) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  const [values, setValues] = useState<Record<string, string>>(() => Object.fromEntries(action.fields.map((f) => [f.name, f.value ?? (f.kind === 'yes_no' ? 'false' : '')])));
  const set = (field: string, v: string) => setValues((was) => ({ ...was, [field]: v }));
  const missing = action.fields.some((f) => f.required && f.kind !== 'yes_no' && !values[f.name]?.trim());
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent title={about ? t('ticketing.screen.actionFor', { action: action.title, row: about }) : action.title} description={action.help} closeLabel={t('common.close')}>
        <form onSubmit={(e) => { e.preventDefault(); if (!missing && !saving) onSend(values); }} className="flex flex-col gap-3 text-15">
          {action.fields.map((f) => <Field key={f.name} id={`${id}-${f.name}`} name={name} field={f} value={values[f.name] ?? ''} onChange={(v) => set(f.name, v)} />)}
          {action.confirm && <p className="m-0">{action.confirm}</p>}
          {error && <p role="alert" className="m-0 break-words text-critical">{error}</p>}
          <div className="flex flex-wrap justify-end gap-2">
            <Button type="button" onClick={onClose}>{t('ticketing.screen.cancel')}</Button>
            <Button type="submit" variant="primary" loading={saving} disabled={missing}>{action.title}</Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function Field({ id, name, field: f, value, onChange }: { id: string; name: string; field: ActionField; value: string; onChange: (v: string) => void }) {
  const { t } = useTranslation();
  const help = f.help ? `${id}-help` : undefined;
  const helpText = f.help && <p id={help} className="m-0 text-14 text-ink-2">{f.help}</p>;
  if (f.kind === 'yes_no') {
    return (
      <div className="flex flex-col gap-1">
        <label className="flex items-center gap-2 font-medium">
          <input type="checkbox" checked={value === 'true'} aria-describedby={help} onChange={(e) => onChange(String(e.target.checked))} /> {f.title}
        </label>
        {helpText}
      </div>
    );
  }
  const common = { id, required: f.required, 'aria-describedby': help };
  return (
    <div className="flex flex-col gap-1">
      <label htmlFor={id} className="font-medium">
        {f.title}{!f.required && <span className="font-normal text-ink-2"> {t('ticketing.screen.optional')}</span>}
      </label>
      {f.kind === 'long_text' ? (
        <textarea {...common} rows={4} maxLength={4000} value={value} onChange={(e) => onChange(e.target.value)} className={`${box} resize-y py-1.5`} />
      ) : f.kind === 'choice' ? (
        <select {...common} value={value} onChange={(e) => onChange(e.target.value)} className={`${box} h-8`}>
          <option value="">{t('ticketing.screen.chooseOne')}</option>
          {f.choices?.map((c) => <option key={c.id} value={c.id}>{c.hint ? `${c.name} (${c.hint})` : c.name}</option>)}
        </select>
      ) : f.kind === 'lookup' ? (
        <LookupField id={id} help={help} name={name} kind={f.lookup ?? ''} title={f.title} value={value} onChange={onChange} />
      ) : (
        <Input {...common} type={f.kind === 'number' ? 'number' : 'text'} step="any" maxLength={4000} autoComplete="off" value={value} onChange={(e) => onChange(e.target.value)} />
      )}
      {helpText}
    </div>
  );
}

/** Something that is searched on the platform and chosen from what it answers. */
function LookupField({ id, help, name, kind, title, value, onChange }: { id: string; help?: string; name: string; kind: string; title: string; value: string; onChange: (id: string) => void }) {
  const { t } = useTranslation();
  const [chosen, setChosen] = useState<TrackerChoice | undefined>(() => (value ? { id: value, name: value, exact: false } : undefined));
  const [text, setText] = useState('');
  const [search, setSearch] = useState('');
  useEffect(() => {
    const h = setTimeout(() => setSearch(text.trim()), 300);
    return () => clearTimeout(h);
  }, [text]);
  const selected = value ? (chosen?.id === value ? chosen : { id: value, name: value, exact: false }) : undefined;
  const q = useQuery({ queryKey: qk.tickets.lookup(name, kind, search), queryFn: ({ signal }) => lookupTrackerChoices(name, kind, search, signal), enabled: !selected && search !== '' });
  const choose = (c?: TrackerChoice) => { setChosen(c); onChange(c?.id ?? ''); };
  if (selected) {
    return (
      <div className="flex items-center justify-between gap-3">
        <span className="min-w-0 break-words">{selected.name}{selected.hint && <span className="text-ink-2"> ({selected.hint})</span>}</span>
        <Button id={id} type="button" aria-label={t('ticketing.screen.changeFor', { value: title })} onClick={() => choose()}>{t('ticketing.screen.change')}</Button>
      </div>
    );
  }
  return (
    <>
      <SearchField id={id} aria-describedby={help} placeholder={t('ticketing.screen.typePart')} value={text} onChange={(e) => setText(e.target.value)} />
      <div aria-live="polite">
        {search === '' ? null : q.isPending ? (
          <p className="m-0 flex items-center gap-2 text-ink-2"><Spinner size={14} /> {t('ticketing.screen.asking')}</p>
        ) : q.isError ? (
          <p role="alert" className="m-0 break-words text-critical">{toProblem(q.error).detail ?? t('ticketing.screen.askFailed')}</p>
        ) : q.data.choices.length === 0 ? (
          <p className="m-0 text-ink-2">{t('ticketing.screen.nothingFound')}</p>
        ) : (
          <>
            <ul className="m-0 max-h-52 list-none overflow-y-auto border-t border-rule p-0">
              {q.data.choices.map((c) => (
                <li key={c.id} className="border-b border-rule">
                  <button type="button" onClick={() => choose(c)} className="block w-full px-2 py-1.5 text-start hover:bg-chrome">
                    <span className="break-words font-medium">{c.name}</span>{c.hint && c.hint !== c.name && <span className="break-words text-ink-2"> {c.hint}</span>}
                  </button>
                </li>
              ))}
            </ul>
            {q.data.more && <p className="m-0 mt-1 text-14 text-ink-2">{t('ticketing.screen.narrow')}</p>}
          </>
        )}
      </div>
    </>
  );
}
