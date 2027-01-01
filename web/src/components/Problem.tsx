import { useTranslation } from 'react-i18next';
import type { Problem } from '@/api/types';
import { cn } from '@/lib/cn';
import { Button } from './Button';
import { IconWarning } from './icons';

/** What to do next, by status. Never an apology. */
export function nextStep(status: number, t: (k: string) => string): string {
  const key = [401, 403, 404, 409, 429, 0].includes(status) ? String(status) : 'default';
  return t(`problem.next.${key}`);
}

/**
 * Shows an RFC 9457 problem: what failed (title), why (detail), what to do
 * next, and the request id to quote to support. The server puts its reason in
 * the title, so a caller that says itself what failed still shows that reason.
 */
export function ProblemMessage({
  problem,
  onRetry,
  next,
  className,
  title,
}: {
  problem: Problem;
  onRetry?: () => void;
  next?: string;
  className?: string;
  title?: string;
}) {
  const { t } = useTranslation();
  const why = problem.detail ?? (title && title !== problem.title ? problem.title : undefined);
  const copy = () => void navigator.clipboard?.writeText(problem.request_id ?? '');
  return (
    <div role="alert" className={cn('border-s-2 border-critical ps-3 text-15', className)}>
      <p className="flex items-center gap-1.5 font-semibold text-ink">
        <IconWarning width={16} height={16} className="text-critical" />
        {title ?? problem.title}
      </p>
      {why && <p className="mt-0.5 text-ink-2 [overflow-wrap:anywhere]">{why}</p>}
      {(next ?? nextStep(problem.status, t)).trim() && <p className="mt-0.5 text-ink-2">{next ?? nextStep(problem.status, t)}</p>}
      {Array.isArray(problem.errors) && problem.errors.length > 0 ? (
        <ul className="mt-1 list-disc ps-4 text-ink-2">
          {problem.errors.map((e, i) => (
            <li key={`${e.field}:${e.message}:${i}`}>
              {e.field}: {e.message}
            </li>
          ))}
        </ul>
      ) : null}
      {problem.request_id && (
        <p className="mt-1 flex items-center gap-2 text-14 text-ink-2">
          <span>{t('common.requestId')}</span>
          <code className="text-ink">{problem.request_id}</code>
          <Button variant="ghost" className="h-6 px-1.5 text-14" onClick={copy}>
            {t('common.copy')}
          </Button>
        </p>
      )}
      {onRetry && (
        <Button className="mt-2" onClick={onRetry}>
          {t('common.retry')}
        </Button>
      )}
    </div>
  );
}
