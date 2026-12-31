import { useMutation, useQuery } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { listFindings, previewTicket, qk, sendTestTicket, toProblem } from '@/api';
import { Button, ProblemMessage, SearchField, Spinner } from '@/components';
import { cn } from '@/lib/cn';

const OPEN = 'state:open,under_investigation,affected';

/** The ticket of a finding as the platform would get it, before anything is switched on. */
export function TrackerTryOut({ name, preview }: { name: string; preview: boolean }) {
  const { t } = useTranslation();
  const [text, setText] = useState('');
  const [search, setSearch] = useState('');
  const [picked, setPicked] = useState<string>();
  useEffect(() => {
    const h = setTimeout(() => setSearch(text.replaceAll('"', ' ').trim()), 300);
    return () => clearTimeout(h);
  }, [text]);
  const q = search ? `${OPEN} "${search}"` : OPEN;
  const found = useQuery({ queryKey: ['tickets', 'screen', name, 'findings', q], queryFn: ({ signal }) => listFindings({ q, sort: '-score', limit: 8, signal }) });
  const items = found.data?.items ?? [];
  const id = picked ?? items[0]?.finding.id;

  return (
    <div className="mt-4 grid grid-cols-[minmax(0,1fr)] gap-x-10 gap-y-6 lg:grid-cols-[340px_minmax(0,1fr)]">
      <section aria-labelledby="try-finding" className="min-w-0">
        <h2 id="try-finding" className="m-0 text-16 font-semibold">{t('ticketing.screen.forFinding')}</h2>
        <SearchField className="mt-2" aria-label={t('ticketing.screen.searchFinding')} placeholder={t('ticketing.screen.searchFinding')} value={text} onChange={(e) => { setText(e.target.value); setPicked(undefined); }} />
        {found.isPending ? (
          <p className="m-0 mt-3 flex items-center gap-2 text-15 text-ink-2"><Spinner size={14} /> {t('ticketing.screen.searching')}</p>
        ) : found.isError ? (
          <ProblemMessage problem={toProblem(found.error)} title={t('ticketing.screen.findingsFailed')} onRetry={() => void found.refetch()} className="mt-3" />
        ) : items.length === 0 ? (
          <p className="m-0 mt-3 text-15 text-ink-2">{t('ticketing.screen.noFinding')}</p>
        ) : (
          <ul className="m-0 mt-2 list-none p-0 text-15">
            {items.map(({ finding: f }) => (
              <li key={f.id}>
                <button
                  type="button"
                  aria-pressed={f.id === id}
                  onClick={() => setPicked(f.id)}
                  className={cn('block w-full border-s-2 px-3 py-1.5 text-start hover:bg-chrome', f.id === id ? 'border-accent font-medium text-ink' : 'border-rule text-ink-2')}
                >
                  <span className="line-clamp-2 break-words">{f.title}</span>
                  <span className="block text-14 font-normal text-ink-2">{t(`ticketing.screen.severity.${f.severity}`, { defaultValue: f.severity })}</span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>
      {id && (preview ? <Ticket key={id} name={name} findingId={id} /> : (
        <section className="min-w-0 text-15">
          <p className="m-0 text-ink-2">{t('ticketing.screen.noPreview')}</p>
          <TestTicket key={id} name={name} findingId={id} />
        </section>
      ))}
    </div>
  );
}

function Ticket({ name, findingId }: { name: string; findingId: string }) {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: qk.tickets.preview(name, findingId), queryFn: () => previewTicket(name, findingId) });
  return (
    <section aria-labelledby="try-ticket" className="min-w-0 border-rule text-15 lg:border-s lg:ps-8">
      <h2 id="try-ticket" className="m-0 text-16 font-semibold">{t('ticketing.screen.wouldGet')}</h2>
      {q.isPending ? (
        <p role="status" className="m-0 mt-3 flex items-center gap-2 text-ink-2"><Spinner size={14} /> {t('ticketing.screen.asking')}</p>
      ) : q.isError ? (
        <ProblemMessage problem={toProblem(q.error)} title={t('ticketing.screen.previewFailed')} onRetry={() => void q.refetch()} className="mt-3" />
      ) : (
        <>
          <p className="m-0 mt-3 break-words text-18 font-semibold leading-snug text-ink">{q.data.title}</p>
          <dl className="m-0 mt-3 grid grid-cols-[minmax(90px,130px)_minmax(0,1fr)] gap-x-3 gap-y-1.5">
            {q.data.fields.map((f, i) => (
              <div key={i} className="contents">
                <dt className="break-words text-ink-2">{f.name}</dt>
                <dd className="m-0 break-words">{f.value}{f.because && <span className="text-ink-2"> ({f.because})</span>}</dd>
              </div>
            ))}
          </dl>
          {q.data.notes.length > 0 && (
            <ul className="m-0 mt-4 list-none space-y-1 border-s-2 border-medium p-0 ps-3">
              {q.data.notes.map((n, i) => <li key={i}>{n}</li>)}
            </ul>
          )}
          <p className="m-0 mt-4 max-w-[80ch] whitespace-pre-wrap break-words">{q.data.body}</p>
          <TestTicket name={name} findingId={findingId} />
        </>
      )}
    </section>
  );
}

function TestTicket({ name, findingId }: { name: string; findingId: string }) {
  const { t } = useTranslation();
  const send = useMutation({ mutationFn: () => sendTestTicket(name, findingId) });
  const r = send.data;
  return (
    <div className="mt-6 border-t border-rule pt-4">
      <Button variant="primary" loading={send.isPending} onClick={() => send.mutate()}>{t('ticketing.screen.sendTest')}</Button>
      <p className="m-0 mt-1.5 text-ink-2">{t('ticketing.screen.sendTestHelp')}</p>
      <div aria-live="polite">
        {r && (
          <p className={cn('m-0 mt-2 border-s-2 ps-3', r.closed ? 'border-accent' : 'border-critical')}>
            {t(r.closed ? 'ticketing.screen.testDone' : 'ticketing.screen.testOpen', { ref: r.ref })}
            {r.close_error && <span className="block break-words text-ink-2">{r.close_error}</span>}
            {r.url && <a href={r.url} target="_blank" rel="noreferrer noopener" className="block">{t('ticketing.screen.openTicket', { ref: r.ref })}</a>}
          </p>
        )}
        {send.isError && <p role="alert" className="m-0 mt-2 break-words text-critical">{toProblem(send.error).detail ?? t('ticketing.screen.testFailed')}</p>}
      </div>
    </div>
  );
}
