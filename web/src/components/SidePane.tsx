import { useEffect, useRef, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { cn } from '@/lib/cn';
import { useMedia } from '@/lib/useMedia';
import { IconButton } from './Button';
import { IconX } from './icons';
import { Skeleton } from './Spinner';

/**
 * The details of the row picked in a list: at the side of the list, or under it on a narrow screen (docs/13).
 * It is there only while something is picked, so that a list nobody has picked from has the whole width. Escape and
 * the button close it, and the focus goes back to the row it was opened from.
 */
export function SidePane({
  label,
  rowId,
  onClose,
  handle,
  flow = false,
  className,
  children,
}: {
  label: string;
  /** The id of the picked row: where the focus returns. */
  rowId: string;
  onClose: () => void;
  /** The grip that resizes the pane, where the list has one. */
  handle?: ReactNode;
  /** The list is part of a page that scrolls as a whole, instead of filling the window and scrolling by itself. */
  flow?: boolean;
  className?: string;
  children: ReactNode;
}) {
  const { t } = useTranslation();
  const ref = useRef<HTMLDivElement>(null);
  const stacked = useMedia('(max-width: 1023px)');
  // Under a long list the details would open out of sight.
  useEffect(() => {
    if (flow && stacked) ref.current?.scrollIntoView?.({ block: 'start' });
  }, [flow, stacked, rowId]);

  const close = () => {
    const row = [...document.querySelectorAll<HTMLElement>('[data-row-id]')].find((r) => r.dataset.rowId === rowId);
    row?.focus();
    onClose();
  };

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // An open dialog or menu takes Escape first, and a field keeps it for itself.
      if (e.key !== 'Escape' || e.defaultPrevented) return;
      const el = e.target as HTMLElement | null;
      if (el && (el.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName))) return;
      close();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  });

  return (
    <div
      ref={ref}
      className={cn(
        'relative border-t border-rule bg-chrome',
        flow
          ? 'min-w-0 lg:border-s lg:border-t-0'
          : 'min-h-[229px] shrink-0 basis-2/5 tablet:min-h-0 tablet:w-[411px] tablet:basis-auto tablet:border-s tablet:border-t-0',
        className,
      )}
    >
      {handle}
      <aside aria-label={label} className={cn('flex flex-col', flow ? 'lg:sticky lg:top-0' : 'h-full')}>
        <div className="flex shrink-0 items-center justify-between border-b border-rule ps-4 pe-2">
          <span className="text-14 text-ink-2">{label}</span>
          <IconButton label={t('common.closePane')} onClick={close}>
            <IconX />
          </IconButton>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto">{children}</div>
      </aside>
    </div>
  );
}

/** The pane before its row has arrived. */
export function PaneLoading() {
  const { t } = useTranslation();
  return (
    <div className="space-y-3 p-4" aria-busy="true" aria-label={t('common.loading')} role="status">
      <Skeleton className="h-4 w-3/4" />
      <Skeleton className="h-3 w-1/2" />
      <Skeleton className="h-3 w-2/3" />
    </div>
  );
}
