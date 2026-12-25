import { useTranslation } from 'react-i18next';
import { IconCheck, IconRefresh, IconWarning } from '@/components/icons';
import { untilShort } from '@/lib/format';
import type { Job } from './jobs';

/** How a job ended, in a mark and in words. */
export function JobResult({ job }: { job: Job }) {
  const { t } = useTranslation();
  if (job.state === 'done') return <span className="flex items-center gap-1.5"><IconCheck width={16} height={16} className="shrink-0 text-resolved" />{t('jobs.done')}</span>;
  if (job.state === 'retry') {
    return <span className="flex items-center gap-1.5"><IconRefresh width={16} height={16} className="shrink-0 text-high" />{t('jobs.retry', { when: untilShort(job.next_try_at), attempt: job.attempt, max: job.max_attempts })}</span>;
  }
  return <span className="flex items-center gap-1.5"><IconWarning width={16} height={16} className="shrink-0 text-critical" />{t('jobs.failed')}</span>;
}
