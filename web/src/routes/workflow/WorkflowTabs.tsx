import { useTranslation } from 'react-i18next';
import { IconFlag, IconPause, IconShieldCheck } from '@/components/icons';
import { cn } from '@/lib/cn';
import type { WorkflowSearch } from './WorkflowRoute';

const TABS = [
  ['acceptances', 'acceptance.tabAcceptances', IconShieldCheck],
  ['held_closes', 'acceptance.tabHeldCloses', IconPause],
  ['groups', 'campaign.tab', IconFlag],
] as const;

/** The three lists of the workflow page, by the same names whichever one is open. */
export function WorkflowTabs({ tab, set }: { tab: NonNullable<WorkflowSearch['tab']>; set: (patch: Partial<WorkflowSearch>) => void }) {
  const { t } = useTranslation();
  return (
    <nav aria-label={t('acceptance.workflow')} className="flex flex-wrap items-center gap-x-4">
      {TABS.map(([k, label, Icon]) => (
        <button
          key={k}
          type="button"
          aria-current={k === tab ? 'page' : undefined}
          onClick={() => set({ tab: k, sel: undefined })}
          className={cn('inline-flex h-9 items-center gap-1.5 border-b-2 text-15', k === tab ? 'border-accent font-semibold text-ink [&>svg]:text-accent' : 'border-transparent text-ink-2 hover:text-ink')}
        >
          <Icon width={16} height={16} className="shrink-0" />
          {t(label)}
        </button>
      ))}
    </nav>
  );
}
