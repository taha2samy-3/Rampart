import { forwardRef, type InputHTMLAttributes } from 'react';
import { cn } from '@/lib/cn';
import { IconSearch } from './icons';
import { Kbd } from './Kbd';

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement> & { mono?: boolean; invalid?: boolean }>(
  function Input({ className, mono, invalid, ...rest }, ref) {
    return (
      <input
        ref={ref}
        aria-invalid={invalid || undefined}
        className={cn(
          'h-8 w-full rounded-ctl border bg-surface px-2.5 text-15 text-ink placeholder:text-ink-2',
          invalid ? 'border-critical' : 'border-rule',
          mono && 'font-mono text-15',
          className,
        )}
        {...rest}
      />
    );
  },
);

export const SearchField = forwardRef<
  HTMLInputElement,
  Omit<InputHTMLAttributes<HTMLInputElement>, 'size'> & { shortcut?: string; size?: 'normal' | 'large' }
>(function SearchField({ className, shortcut, size = 'normal', ...rest }, ref) {
  return (
    <div className={cn('relative flex items-center', className)}>
      <IconSearch {...(size === 'large' && { width: 22, height: 22 })} className="pointer-events-none absolute start-2.5 text-ink-2" />
      <input
        ref={ref}
        type="search"
        className={cn(
          'w-full rounded-ctl border border-rule bg-surface pe-8 max-sm:pe-2 placeholder:text-ink-2 [&::-webkit-search-cancel-button]:hidden',
          size === 'large' ? 'h-10 ps-10 text-16 max-sm:ps-9' : 'h-8 ps-8 text-15',
        )}
        {...rest}
      />
      {shortcut && (
        <span className="pointer-events-none absolute end-2 max-sm:hidden">
          <Kbd>{shortcut}</Kbd>
        </span>
      )}
    </div>
  );
});
