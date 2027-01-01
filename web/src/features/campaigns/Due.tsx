import { useTranslation } from 'react-i18next';
import type { FindingGroup } from '@/api/types';
import { absoluteDate } from '@/lib/format';
import { cn } from '@/lib/cn';
import { daysLeft, standing } from './progress';

/** When a campaign ends, and whether it is late, finished or closed. */
export function Due({ group: g, className }: { group: FindingGroup; className?: string }) {
  const { t } = useTranslation();
  const s = standing(g);
  let text = '—';
  if (s === 'closed') text = t('campaign.closed');
  else if (s === 'done') text = t('campaign.done');
  else if (s === 'late') text = t('campaign.late', { count: -daysLeft(g.due_on!) });
  else if (s === 'due') text = daysLeft(g.due_on!) === 0 ? t('campaign.today') : t('campaign.daysLeft', { count: daysLeft(g.due_on!) });
  return (
    <span className={cn(s === 'late' ? 'font-medium text-critical' : 'text-ink-2', className)} title={g.due_on ? absoluteDate(g.due_on) : undefined}>
      {text}
    </span>
  );
}
