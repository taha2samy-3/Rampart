import { forwardRef, useImperativeHandle, useLayoutEffect, useRef, type HTMLAttributes, type TdHTMLAttributes, type ThHTMLAttributes } from 'react';
import { cn } from '@/lib/cn';
import { IconChevronDown } from './icons';

/**
 * Dense, rule-divided, no zebra. A row is at least 36 px high; a list with two lines in a row sets its own height.
 *
 * `stack`: on a phone a row becomes a block, and every value stands under the row's first cell with the heading of its
 * column beside it (`.stack` in index.css), so that nothing is cut and nobody scrolls sideways. The headings are read
 * from the table itself, so they cannot differ from it. A heading that is only for screen readers gives no label.
 */
export const Table = forwardRef<HTMLTableElement, HTMLAttributes<HTMLTableElement> & { stack?: boolean }>(function Table({ className, stack, ...p }, ref) {
  const own = useRef<HTMLTableElement>(null);
  useImperativeHandle(ref, () => own.current!, []);
  // After every render: new rows come with a new render of the table.
  useLayoutEffect(() => {
    if (stack && own.current) labelCells(own.current);
  });
  return <table ref={own} className={cn('w-full table-fixed border-collapse text-15', stack && 'stack', className)} {...p} />;
});

/** A browser forgets that a table is one when its parts are laid out as blocks, so the roles are written down too. */
function labelCells(table: HTMLTableElement) {
  const labels = Array.from(table.tHead?.rows[0]?.cells ?? [], (th) => {
    const copy = th.cloneNode(true) as HTMLElement;
    copy.querySelectorAll('.sr-only').forEach((x) => x.remove());
    return copy.textContent?.trim() ?? '';
  });
  if (!table.hasAttribute('role')) table.setAttribute('role', 'table');
  const cell = table.getAttribute('role') === 'grid' ? 'gridcell' : 'cell';
  for (const row of table.querySelectorAll('tr')) row.setAttribute('role', 'row');
  for (const th of table.querySelectorAll('thead th')) th.setAttribute('role', 'columnheader');
  for (const body of table.tBodies) {
    body.setAttribute('role', 'rowgroup');
    for (const row of body.rows) {
      Array.from(row.cells).forEach((td, i) => {
        td.setAttribute('role', cell);
        if (i > 0 && labels[i]) td.setAttribute('data-label', labels[i]);
        else td.removeAttribute('data-label');
      });
    }
  }
}
export const THead = (p: HTMLAttributes<HTMLTableSectionElement>) => <thead {...p} />;
export const TBody = (p: HTMLAttributes<HTMLTableSectionElement>) => <tbody {...p} />;
export const Tr = forwardRef<HTMLTableRowElement, HTMLAttributes<HTMLTableRowElement> & { selected?: boolean }>(function Tr({ className, selected, ...p }, ref) {
  return (
    <tr
      ref={ref}
      aria-selected={selected}
      className={cn('h-9 border-b border-rule', selected ? 'bg-chrome' : 'hover:bg-chrome/60', className)}
      {...p}
    />
  );
});

// Cells are positioned so that a label for screen readers stays in the table's scroll box and does not widen the page.
export function Th({
  className,
  align = 'start',
  sort,
  onSort,
  children,
  ...p
}: Omit<ThHTMLAttributes<HTMLTableCellElement>, 'align'> & {
  align?: 'start' | 'end';
  sort?: 'ascending' | 'descending' | 'none';
  onSort?: () => void;
}) {
  return (
    <th
      scope="col"
      aria-sort={sort}
      className={cn('relative h-8 border-b border-rule bg-surface px-3 text-14 font-medium text-ink-2', align === 'end' ? 'text-end' : 'text-start', className)}
      {...p}
    >
      {onSort ? (
        <button type="button" onClick={onSort} className="inline-flex items-center gap-1 font-medium hover:text-ink">
          {children}
          {sort && sort !== 'none' && <IconChevronDown width={14} height={14} className={sort === 'ascending' ? 'rotate-180' : ''} />}
        </button>
      ) : (
        children
      )}
    </th>
  );
}
export function Td({ className, align = 'start', ...p }: Omit<TdHTMLAttributes<HTMLTableCellElement>, 'align'> & { align?: 'start' | 'end' }) {
  return <td className={cn('relative overflow-hidden text-ellipsis whitespace-nowrap px-3', align === 'end' ? 'text-end tnum' : 'text-start', className)} {...p} />;
}
