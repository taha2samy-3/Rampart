import type { ReactNode } from 'react';
import { cn } from '@/lib/cn';
import { NAV_ITEMS } from './nav';

/** The heading of a screen, with the icon the sidebar has for it (D250). Every screen of the sidebar uses it. */
export function PageTitle({ nav, className, children }: { nav: string; className?: string; children: ReactNode }) {
  const Icon = NAV_ITEMS.find((i) => i.id === nav)?.icon;
  return (
    <h1 className={cn('display m-0 flex items-center gap-2.5 text-22 font-semibold leading-tight [word-spacing:0.08em]', className)}>
      {Icon && <Icon width={32} height={32} strokeWidth={1.25} className="shrink-0 text-accent" />}
      {children}
    </h1>
  );
}
