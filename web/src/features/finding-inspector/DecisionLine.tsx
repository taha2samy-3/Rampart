import { useTranslation } from 'react-i18next';
import type { Decision } from '@/api/types';

/** What the decision table of the SLA policy says about a finding, and how long that gives (D239). */
export function DecisionLine({ decision: d }: { decision?: Decision | null }) {
  const { t } = useTranslation();
  if (!d) return null;
  const time = d.no_deadline ? t('decision.none') : d.days ? t('decision.days', { count: d.days }) : t('decision.matrix');
  return (
    <div className="mt-3 text-15">
      <p className="m-0"><span className="text-ink-2">{t('decision.label')}</span> <span className="font-semibold">{d.title || d.name}</span></p>
      <p className="m-0 mt-0.5 text-14 text-ink-2">{d.reason && `${d.reason.replace(/\.$/, '')}. `}{time}</p>
    </div>
  );
}
