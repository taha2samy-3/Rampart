import { useState, type ReactElement, type ReactNode } from 'react';
import * as T from '@radix-ui/react-tooltip';
import { cn } from '@/lib/cn';

const ROOM_BESIDE = 900;

/**
 * A box with more about one thing on the page, attached to that thing. It opens by pointing at it or by keyboard focus,
 * the pointer can go into it, and it closes with Escape. It says nothing that can be read or done only there with the
 * keyboard: focus does not go into it.
 */
export function HoverBox({ children, content, spoken, side, delay = 150, opensOnPress, className }: {
  children: ReactElement;
  content: ReactNode;
  /** What a screen reader says of the box, as one text. */
  spoken: string;
  /** Where it goes when the window is wide. In a narrow one it is under or over the thing. */
  side?: 'left' | 'right';
  delay?: number;
  /** A press opens it, so that it can be read on a touch screen. Not for a thing that does something else when pressed. */
  opensOnPress?: boolean;
  className?: string;
}) {
  const [open, setOpen] = useState(false);
  const press = opensOnPress
    ? {
        onPointerDown: (e: React.PointerEvent) => e.preventDefault(),
        onClick: (e: React.MouseEvent) => {
          e.preventDefault();
          setOpen(true);
        },
      }
    : {};
  return (
    // A provider of its own: after one box was open, the next one must not open at once while the pointer passes by.
    <T.Provider delayDuration={delay} skipDelayDuration={0}>
      <T.Root open={open} onOpenChange={setOpen}>
        <T.Trigger asChild {...press}>{children}</T.Trigger>
        <T.Portal>
          <T.Content
            aria-label={spoken}
            side={side && window.innerWidth >= ROOM_BESIDE ? side : 'bottom'}
            align="start"
            sideOffset={6}
            collisionPadding={12}
            onClick={(e) => e.stopPropagation()} // a press in the box is not a press on the row that the thing is in
            className={cn('z-50 max-h-[var(--radix-tooltip-content-available-height)] max-w-[calc(100vw-24px)] cursor-default overflow-y-auto rounded-lg border border-rule bg-surface p-4 text-start font-sans text-14 text-ink shadow-lg', className)}
          >
            {content}
          </T.Content>
        </T.Portal>
      </T.Root>
    </T.Provider>
  );
}
