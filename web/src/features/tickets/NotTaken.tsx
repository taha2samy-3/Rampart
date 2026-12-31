import { useTranslation } from 'react-i18next';
import type { NamedForTickets } from '@/api/types';

/** Why a request about the tickets of many findings left some of them out. */
export function NotTaken({ of: { has_ticket: has, not_open: closed } }: { of: NamedForTickets }) {
  const { t } = useTranslation();
  return (
    <>
      {has > 0 && <p className="m-0">{t('ticketing.ask.hasTicket', { count: has })}</p>}
      {closed > 0 && <p className="m-0">{t('ticketing.ask.notOpen', { count: closed })}</p>}
    </>
  );
}

export function NotTakenList({ of, title }: { of: NamedForTickets; title: string }) {
  const failed = of.failed ?? [];
  if (!failed.length) return null;
  return (
    <section aria-label={title}>
      <h3 className="m-0 mb-1 text-15 font-semibold">{title}</h3>
      <ul className="m-0 list-none p-0">
        {failed.map((x) => (
          <li key={x.id} className="border-b border-rule py-1"><span className="font-mono text-14">{x.id.slice(0, 8)}</span> {x.error}</li>
        ))}
      </ul>
    </section>
  );
}
