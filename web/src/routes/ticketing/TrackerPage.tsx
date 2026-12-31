import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { getTrackerPage, pressTrackerAction, qk, toProblem } from '@/api';
import type { PageAction, PageBlock, PageCell, PageRow, ScreenPage } from '@/api/types';
import { Button, ProblemMessage, Spinner, Table, TBody, Td, Th, THead, Tr } from '@/components';
import { IconCheck, IconRefresh, IconWarning } from '@/components/icons';
import { cn } from '@/lib/cn';
import { ActionDialog } from './ActionDialog';

interface Press {
  action: PageAction;
  row?: PageRow;
}

/** A page that only this container has. It says what is on it and which buttons there are, and it is drawn here (D282). */
export function TrackerPage({ name, page }: { name: string; page: ScreenPage }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const [open, setOpen] = useState<Press>();
  const q = useQuery({ queryKey: qk.tickets.page(name, page.id), queryFn: ({ signal }) => getTrackerPage(name, page.id, signal) });
  const press = useMutation({
    mutationFn: ({ action, row, values }: Press & { values: Record<string, string> }) => pressTrackerAction(name, page.id, action.id, { row: row?.id, values }),
    onSuccess: () => {
      setOpen(undefined);
      return qc.invalidateQueries({ queryKey: qk.tickets.page(name, page.id) });
    },
  });
  const start = (p: Press) => {
    press.reset();
    if (p.action.fields.length > 0 || p.action.confirm) setOpen(p);
    else press.mutate({ ...p, values: {} });
  };
  const busy = (p: Press) => press.isPending && press.variables.action.id === p.action.id && press.variables.row?.id === p.row?.id;
  const failed = press.isError ? (toProblem(press.error).detail ?? t('ticketing.screen.notDone')) : undefined;
  const ofPage = q.data?.actions.filter((a) => !a.on_row) ?? [];

  return (
    <section aria-labelledby="page-title" className="mt-4 text-15">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 id="page-title" className="m-0 text-16 font-semibold">{page.title}</h2>
          {page.help && <p className="m-0 mt-0.5 max-w-[80ch] text-ink-2">{page.help}</p>}
        </div>
        <div className="flex flex-wrap gap-2">
          {ofPage.map((a) => <Button key={a.id} variant="primary" loading={busy({ action: a })} disabled={press.isPending} onClick={() => start({ action: a })}>{a.title}</Button>)}
          <Button loading={q.isFetching && !q.isPending} disabled={q.isFetching} onClick={() => void q.refetch()}><IconRefresh width={16} height={16} /> {t('ticketing.screen.refresh')}</Button>
        </div>
      </div>
      <div aria-live="polite">
        {press.isSuccess && (
          <p className="m-0 mt-3 border-s-2 border-accent ps-3">
            {press.data.message || t('ticketing.screen.done')}
            {press.data.link && <a href={press.data.link} target="_blank" rel="noreferrer noopener" className="block">{t('ticketing.screen.look')}</a>}
          </p>
        )}
        {failed && !open && <p role="alert" className="m-0 mt-3 break-words border-s-2 border-critical ps-3 text-critical">{failed}</p>}
      </div>

      {q.isPending ? (
        <p role="status" className="m-0 mt-4 flex items-center gap-2 text-ink-2"><Spinner size={14} /> {t('ticketing.screen.asking')}</p>
      ) : q.isError ? (
        <ProblemMessage problem={toProblem(q.error)} title={t('ticketing.screen.pageFailed', { page: page.title })} onRetry={() => void q.refetch()} className="mt-4" />
      ) : (
        <div className="mt-4 space-y-6">
          {q.data.blocks.map((b, i) => <Block key={i} block={b} label={b.title || page.title} actions={q.data.actions} busy={busy} waiting={press.isPending} onPress={start} />)}
        </div>
      )}

      {open && (
        <ActionDialog
          name={name}
          action={open.action}
          about={open.row && rowName(open.row)}
          saving={press.isPending}
          error={failed}
          onSend={(values) => press.mutate({ ...open, values })}
          onClose={() => setOpen(undefined)}
        />
      )}
    </section>
  );
}

const rowName = (r: PageRow) => r.cells[0]?.text || r.id;

function Block({ block: b, label, actions, busy, waiting, onPress }: { block: PageBlock; label: string; actions: PageAction[]; busy: (p: Press) => boolean; waiting: boolean; onPress: (p: Press) => void }) {
  const { t } = useTranslation();
  const table = b.table;
  const withActions = table?.rows.some((r) => r.actions?.length);
  return (
    <div>
      {b.title && <h3 className="m-0 text-15 font-semibold">{b.title}</h3>}
      {b.text && <p className="m-0 mt-1 max-w-[80ch] whitespace-pre-wrap break-words">{b.text}</p>}
      {b.facts && b.facts.length > 0 && (
        <dl className="m-0 mt-2 grid grid-cols-[minmax(90px,200px)_minmax(0,1fr)] gap-x-3 gap-y-1.5">
          {b.facts.map((f, i) => (
            <div key={i} className="contents">
              <dt className="break-words text-ink-2">{f.name}</dt>
              <dd className="m-0 break-words">{f.value}{f.because && <span className="text-ink-2"> ({f.because})</span>}</dd>
            </div>
          ))}
        </dl>
      )}
      {table && (table.rows.length === 0 ? <p className="m-0 mt-2 text-ink-2">{table.empty || t('ticketing.screen.noRows')}</p> : (
        <>
          <Table stack aria-label={label} className="mt-2">
            <THead>
              <Tr>
                {table.columns.map((c, i) => <Th key={i}>{c}</Th>)}
                {withActions && <Th><span className="sr-only">{t('ticketing.colActions')}</span></Th>}
              </Tr>
            </THead>
            <TBody>
              {table.rows.map((r, i) => (
                <Tr key={`${r.id}:${i}`} className="align-top">
                  {r.cells.map((c, j) => <Td key={j} className={cn('whitespace-normal break-words py-2', j === 0 && 'font-medium')}><Cell cell={c} /></Td>)}
                  {withActions && (
                    <Td className="whitespace-normal py-2">
                      <span className="flex flex-wrap justify-end gap-2 max-sm:justify-start">
                        {actions.filter((a) => r.actions?.includes(a.id)).map((a) => (
                          <Button key={a.id} loading={busy({ action: a, row: r })} disabled={waiting} aria-label={t('ticketing.screen.actionFor', { action: a.title, row: rowName(r) })} onClick={() => onPress({ action: a, row: r })}>{a.title}</Button>
                        ))}
                      </span>
                    </Td>
                  )}
                </Tr>
              ))}
            </TBody>
          </Table>
          {table.more && <p className="m-0 mt-2 text-ink-2">{t('ticketing.screen.firstRows', { count: table.rows.length })}</p>}
        </>
      ))}
    </div>
  );
}

function Cell({ cell: c }: { cell: PageCell }) {
  const text = c.link ? <a href={c.link} target="_blank" rel="noreferrer noopener">{c.text || c.link}</a> : c.text;
  if (!c.tone) return <>{text}</>;
  const Icon = c.tone === 'good' ? IconCheck : IconWarning;
  return (
    <span className="inline-flex items-start gap-1.5">
      <Icon width={16} height={16} className={cn('mt-[3px] shrink-0', { good: 'text-accent', warning: 'text-high', bad: 'text-critical' }[c.tone])} />
      <span className="min-w-0">{text}</span>
    </span>
  );
}
