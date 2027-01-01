import { useEffect, useRef } from 'react';
import * as T from '@radix-ui/react-tabs';
import type { ComponentType, SVGProps } from 'react';
import { cn } from '@/lib/cn';

export type TabIcon = ComponentType<SVGProps<SVGSVGElement>>;

export const Tabs = T.Root;
export const TabsContent = T.Content;

/** Underline tabs: the active one gets a 2 px bar and weight, not a filled pill. On a narrow screen the row scrolls; a tab never breaks into two lines. */
export function TabsList({ children, label }: { children: React.ReactNode; label: string }) {
  const ref = useRef<HTMLDivElement>(null);
  // An address can open a tab that is out of sight on a narrow screen: bring it into the row.
  useEffect(() => {
    const row = ref.current;
    const tab = row?.querySelector<HTMLElement>('[data-state=active]');
    if (!row || !tab) return;
    const r = row.getBoundingClientRect();
    const a = tab.getBoundingClientRect();
    if (a.left < r.left || a.right > r.right) row.scrollLeft += a.left - r.left - (r.width - a.width) / 2;
  });
  return (
    <T.List ref={ref} aria-label={label} className="flex max-w-full gap-4 overflow-x-auto overflow-y-hidden shadow-[inset_0_-1px_0_var(--rule)]">
      {children}
    </T.List>
  );
}
/** Every tab has an icon (D250); it repeats what the name says, so a screen reader does not hear it. */
export function TabsTrigger({ value, icon: Icon, children }: { value: string; icon: TabIcon; children: React.ReactNode }) {
  return (
    <T.Trigger
      value={value}
      className={cn(
        'inline-flex h-9 shrink-0 items-center gap-1.5 whitespace-nowrap border-b-2 border-transparent text-15 text-ink-2 hover:text-ink',
        'data-[state=active]:border-accent data-[state=active]:font-semibold data-[state=active]:text-ink data-[state=active]:[&>svg]:text-accent',
      )}
    >
      <Icon width={16} height={16} className="shrink-0" />
      {/* One item: a flex row would drop the spaces between a name and its count. */}
      <span>{children}</span>
    </T.Trigger>
  );
}
