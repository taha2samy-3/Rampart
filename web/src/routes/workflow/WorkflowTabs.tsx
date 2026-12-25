import { useTranslation } from 'react-i18next';
import { cn } from '@/lib/cn';
import type { WorkflowSearch } from './WorkflowRoute';

const TABS = [
  ['acceptances', 'acceptance.tabAcceptances'],
  ['held_closes', 'acceptance.tabHeldCloses'],
  ['groups', 'campaign.tab'],
] as const;

/** The three lists of the workflow page, by the same names whichever one is open. */
export function WorkflowTabs({ tab, set }: { tab: NonNullable<WorkflowSearch['tab']>; set: (patch: Partial<WorkflowSearch>) => void }) {
  const { t } = useTranslation();
  return (
    <nav aria-label={t('acceptance.workflow')} className="flex flex-wrap items-center gap-1">
      {TABS.map(([k, label]) => (
        <button
          key={k}
          type="button"
          aria-current={k === tab ? 'page' : undefined}
          onClick={() => set({ tab: k, sel: undefined })}
          className={cn('rounded-ctl px-2.5 py-1 text-15', k === tab ? 'bg-surface font-semibold text-ink' : 'font-medium text-ink-2 transition-colors hover:text-ink')}
        >
          {t(label)}
        </button>
      ))}
    </nav>
  );
}
