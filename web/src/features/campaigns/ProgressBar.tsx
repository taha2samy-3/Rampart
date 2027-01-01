import { useTranslation } from 'react-i18next';
import type { GroupProgress } from '@/api/types';
import { cn } from '@/lib/cn';
import { counted } from './progress';

const PARTS = [
  ['fixed', 'bg-resolved'],
  ['dismissed', 'bg-info'],
  ['in_progress', 'bg-accent'],
] as const;

/** How far a group is: fixed, dismissed and in progress, on a track that is what nobody has started. The numbers are always written beside it. */
export function ProgressBar({ progress: p, className }: { progress: GroupProgress; className?: string }) {
  const { t } = useTranslation();
  const all = counted(p);
  if (!all) return null;
  const label = t('campaign.barLabel', { fixed: p.fixed, dismissed: p.dismissed, inProgress: p.in_progress, open: p.open });
  return (
    <span role="img" aria-label={label} title={label} className={cn('flex h-2 w-full gap-px overflow-hidden rounded-ctl bg-rule', className)}>
      {PARTS.map(([k, color]) => p[k] > 0 && <span key={k} className={color} style={{ width: `${(100 * p[k]) / all}%` }} />)}
    </span>
  );
}
