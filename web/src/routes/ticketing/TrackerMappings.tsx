import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { qk, setTrackerMapping, suggestTrackerChoices, toProblem } from '@/api';
import type { MappingKind, TrackerChoice, TrackerScreen, TrackerScreenKind, TrackerSuggestion } from '@/api/types';
import { Button, Spinner, Table, TBody, Td, Th, THead, Tr } from '@/components';
import { cn } from '@/lib/cn';
import { absoluteDate } from '@/lib/format';
import { ChoiceDialog } from './ChoiceDialog';

/** The server asks the platform about this many values in one call. */
const PAGE = 25;

type Row = TrackerScreenKind['rows'][number];

export function TrackerMappings({ name, screen, kind }: { name: string; screen: TrackerScreen; kind?: MappingKind }) {
  const { t } = useTranslation();
  const active = screen.kinds.find((k) => k.kind === kind) ?? screen.kinds[0];
  if (!active) return <p className="mt-4 text-15 text-ink-2">{t('ticketing.screen.noKinds')}</p>;
  return (
    <div className="mt-4 grid grid-cols-[minmax(0,1fr)] gap-x-8 gap-y-4 md:grid-cols-[210px_minmax(0,1fr)]">
      <nav aria-label={t('ticketing.screen.kinds')}>
        <ul className="m-0 flex list-none gap-x-4 overflow-x-auto p-0 text-15 md:flex-col">
          {screen.kinds.map((k) => (
            <li key={k.kind} className="shrink-0">
              <Link
                to="/ticketing/$name"
                params={{ name }}
                search={{ kind: k.kind }}
                replace
                aria-current={k === active ? 'page' : undefined}
                className={cn(
                  'flex items-center justify-between gap-3 border-rule py-2 no-underline max-md:border-b-2 md:border-s-2 md:px-3',
                  k === active ? 'border-accent font-semibold text-ink' : 'text-ink-2 hover:text-ink',
                )}
              >
                <span>{t(`ticketing.screen.kind.${k.kind}`)}</span>
                <span className="tnum font-normal text-ink-2">{t('ticketing.screen.chosen', { n: k.rows.filter((r) => r.mapping).length })}</span>
              </Link>
            </li>
          ))}
        </ul>
      </nav>
      <MappingTable key={active.kind} name={name} kind={active} />
    </div>
  );
}

function MappingTable({ name, kind }: { name: string; kind: TrackerScreenKind }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const [pages, setPages] = useState(1);
  const [choosing, setChoosing] = useState<string>();
  const [savingSources, setSavingSources] = useState<ReadonlySet<string>>(() => new Set());
  const rows = kind.rows.slice(0, pages * PAGE);
  const [found, setFound] = useState<Record<string, TrackerSuggestion>>({});

  const save = useMutation({
    mutationFn: (m: { source: string; target: string | null; target_name?: string }) => setTrackerMapping(name, { kind: kind.kind, ...m }),
    onMutate: (vars) => {
      setSavingSources((cur) => new Set(cur).add(vars.source));
    },
    onSuccess: async (_data, vars) => {
      // Only close the chooser if it belongs to the row whose save finished.
      setChoosing((cur) => (cur === vars.source ? undefined : cur));
      qc.removeQueries({ queryKey: qk.tickets.previews(name) }); // they were drawn with the choice before this one
      await qc.invalidateQueries({ queryKey: qk.tickets.screen(name), exact: true });
    },
    onSettled: (_data, _err, vars) => {
      setSavingSources((cur) => {
        const next = new Set(cur);
        next.delete(vars.source);
        return next;
      });
    },
  });
  const label = t(`ticketing.screen.kind.${kind.kind}`);

  return (
    <section aria-labelledby="mapping-title" className="min-w-0">
      <h2 id="mapping-title" className="m-0 text-16 font-semibold">{label}</h2>
      {kind.help && <p className="m-0 mt-0.5 max-w-[80ch] text-15 text-ink-2">{kind.help}</p>}
      {kind.when_empty && <p className="m-0 mt-0.5 max-w-[80ch] text-15 text-ink-2">{t('ticketing.screen.whenEmpty', { what: kind.when_empty })}</p>}
      {save.isError && <p role="alert" className="m-0 mt-2 text-15 text-critical">{toProblem(save.error).detail ?? t('ticketing.screen.notSaved')}</p>}

      {kind.rows.length === 0 ? (
        <p className="m-0 mt-4 text-15 text-ink-2">{t(`ticketing.screen.empty.${kind.kind}`)}</p>
      ) : (
        <Table stack aria-label={label} className="mt-3">
          <THead>
            <Tr>
              <Th className="w-[34%]">{t('ticketing.screen.inRampart')}</Th>
              <Th className="w-[36%]">{kind.title}</Th>
              <Th><span className="sr-only">{t('ticketing.colActions')}</span></Th>
            </Tr>
          </THead>
          {Array.from({ length: Math.ceil(rows.length / PAGE) }, (_, i) => (
            <Rows
              key={i}
              name={name}
              kind={kind}
              rows={rows.slice(i * PAGE, (i + 1) * PAGE)}
              known={found}
              busySources={savingSources}
              onFound={setFound}
              onChoose={(source) => { save.reset(); setChoosing(source); }}
              onSave={save.mutate}
            />
          ))}
        </Table>
      )}
      {kind.rows.length > rows.length && <Button className="mt-3" onClick={() => setPages(pages + 1)}>{t('ticketing.screen.more', { count: kind.rows.length - rows.length })}</Button>}
      {kind.more && kind.rows.length === rows.length && <p className="m-0 mt-3 text-15 text-ink-2">{t('ticketing.screen.tooMany', { count: kind.rows.length })}</p>}

      {choosing !== undefined && (
        <ChoiceDialog
          name={name}
          kind={kind}
          source={choosing}
          suggested={fitting(kind.kind, found[choosing])}
          saving={savingSources.has(choosing)}
          error={save.isError && save.variables?.source === choosing ? (toProblem(save.error).detail ?? t('ticketing.screen.notSaved')) : undefined}
          onClose={() => setChoosing(undefined)}
          onChoose={(c) => save.mutate({ source: choosing, target: c?.id ?? '', target_name: c?.name })}
        />
      )}
    </section>
  );
}

/** What the platform found for a value. For a person everything it found may be the one; for the others it lists all it has. */
function fitting(kind: MappingKind, s?: TrackerSuggestion): TrackerChoice[] {
  if (!s) return [];
  return kind === 'person' ? s.choices : s.choices.filter((c) => c.exact);
}

interface RowActions {
  busySources: ReadonlySet<string>;
  onChoose: (source: string) => void;
  onSave: (m: { source: string; target: string | null; target_name?: string }) => void;
}

/** One page of rows. The platform is asked about those that nobody decided. */
function Rows({ name, kind, rows, known, onFound, ...actions }: RowActions & {
  name: string; kind: TrackerScreenKind; rows: Row[]; known: Record<string, TrackerSuggestion>; onFound: (f: (was: Record<string, TrackerSuggestion>) => Record<string, TrackerSuggestion>) => void;
}) {
  const { t } = useTranslation();
  const open = rows.filter((r) => !r.mapping).map((r) => r.source);
  const q = useQuery({
    queryKey: qk.tickets.suggestions(name, kind.kind, open),
    queryFn: async () => {
      // One choice changes the list, and the platform is not asked again about all the others.
      const have = open.flatMap((s) => (known[s] && !known[s].error ? [known[s]] : []));
      const ask = open.filter((s) => !have.some((h) => h.source === s));
      if (ask.length === 0) return have;
      const items = await suggestTrackerChoices(name, kind.kind, ask);
      onFound((was) => ({ ...was, ...Object.fromEntries(items.map((i) => [i.source, i])) }));
      return [...have, ...items];
    },
    enabled: open.length > 0,
    staleTime: 5 * 60_000,
    placeholderData: (was) => was, // a row that was just decided does not make the others blink
  });
  const by = new Map(q.data?.map((s) => [s.source, s]));
  return (
    <TBody>
      {rows.map((r) => (
        <MappingRow
          key={r.source}
          kind={kind}
          row={r}
          suggestion={by.get(r.source)}
          asking={q.isPending || q.isPlaceholderData && !by.has(r.source)}
          failed={q.isError ? (toProblem(q.error).detail ?? t('ticketing.screen.askFailed')) : undefined}
          {...actions}
        />
      ))}
    </TBody>
  );
}

function MappingRow({ kind, row, suggestion, asking, failed, busySources, onChoose, onSave }: RowActions & {
  kind: TrackerScreenKind; row: Row; suggestion?: TrackerSuggestion; asking: boolean; failed?: string;
}) {
  const { t } = useTranslation();
  const m = row.mapping;
  const fits = fitting(kind.kind, suggestion);
  const sure = fits.filter((c) => c.exact);
  const one = sure.length === 1 ? sure[0] : undefined;
  const shown = kind.kind === 'severity' ? t(`ticketing.screen.severity.${row.source}`, { defaultValue: row.source }) : row.source;

  let value: React.ReactNode;
  let why: React.ReactNode;
  if (m) {
    value = m.target ? (m.target_name || m.target) : t(kind.kind === 'person' ? 'ticketing.screen.nobody' : 'ticketing.screen.nothing');
    why = m.origin === 'resource'
      ? t('ticketing.screen.fromResource')
      : t('ticketing.screen.chosenBy', { who: (m.by ?? '').replace(/^user:/, ''), on: absoluteDate(m.at) });
  } else if (failed || suggestion?.error) {
    value = <span className="text-ink-2">{t('ticketing.screen.notChosen')}</span>;
    why = <span className="text-critical">{failed ?? suggestion?.error}</span>;
  } else if (asking) {
    value = <span className="inline-flex items-center gap-2 text-ink-2"><Spinner size={14} /> {t('ticketing.screen.asking')}</span>;
  } else if (one) {
    value = one.name;
    why = t(kind.automatic ? 'ticketing.screen.found' : 'ticketing.screen.suggested');
  } else {
    value = <span className="text-ink-2">{t('ticketing.screen.notChosen')}</span>;
    why = kind.kind !== 'person' ? undefined
      : fits.length > 1 ? <span className="font-medium text-high">{t('ticketing.screen.several', { count: fits.length })}</span>
        : fits.length === 1 ? t('ticketing.screen.notSure', { name: fits[0]!.name })
          : t('ticketing.screen.noAccount');
  }

  const loading = busySources.has(row.source);
  return (
    <Tr className="align-top">
      <Td className="whitespace-normal break-words py-2">
        <span className="block font-medium text-ink">{shown}</span>
        <span className="block text-14 text-ink-2">{t('ticketing.screen.open', { count: row.open })}</span>
      </Td>
      <Td className="whitespace-normal break-words py-2">
        <span className="block">{value}</span>
        {why && <span className="block text-14 text-ink-2">{why}</span>}
      </Td>
      <Td className="whitespace-normal py-2">
        {m?.origin !== 'resource' && (
          <span className="flex flex-wrap justify-end gap-2 max-sm:justify-start">
            {!m && one && !kind.automatic && (
              <Button loading={loading} aria-label={t('ticketing.screen.takeFor', { name: one.name, value: shown })} onClick={() => onSave({ source: row.source, target: one.id, target_name: one.name })}>
                {t('ticketing.screen.take')}
              </Button>
            )}
            <Button disabled={loading} aria-label={t(m ? 'ticketing.screen.changeFor' : 'ticketing.screen.chooseFor', { value: shown })} onClick={() => onChoose(row.source)}>
              {t(m ? 'ticketing.screen.change' : 'ticketing.screen.choose')}
            </Button>
            {m && (
              <Button loading={loading} aria-label={t('ticketing.screen.clearFor', { value: shown })} onClick={() => onSave({ source: row.source, target: null })}>
                {t('ticketing.screen.clear')}
              </Button>
            )}
          </span>
        )}
      </Td>
    </Tr>
  );
}
