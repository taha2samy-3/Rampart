import { useState } from 'react';
import { useNavigate } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { Menu, MenuContent, MenuItem, MenuLabel, MenuSeparator, MenuTrigger } from '@/components';
import { IconJobs } from '@/components/icons';
import { sinceShort, untilShort } from '@/lib/format';
import { FREQUENT_S, jobTitle, sum, useJobs } from './jobs';
import { JobResult } from './JobResult';

/** In the top bar of every screen: how many jobs run now. Opened, it names them, the last one that ended and the next one due. */
export function JobsMenu() {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const { data, refetch } = useJobs(open);
  if (!data) return null;
  const running = sum(data, 'running');
  const waiting = sum(data, 'waiting') + sum(data, 'retrying');
  const last = data.recent[0];
  const next = data.schedule.filter((s) => s.next_at && s.every_seconds > FREQUENT_S).sort((a, b) => (a.next_at! < b.next_at! ? -1 : 1))[0];
  return (
    <Menu open={open} onOpenChange={(nextOpen) => { setOpen(nextOpen); if (nextOpen) void refetch(); }}>
      <MenuTrigger aria-label={t('jobs.menuLabel', { running, waiting })} className="inline-flex h-10 items-center gap-1 rounded-ctl px-2 text-16 hover:bg-chrome max-sm:hidden">
        <IconJobs width={24} height={24} className={running > 0 ? 'text-accent' : undefined} />
        {running > 0 && <span aria-hidden="true" className="font-semibold">{running}</span>}
      </MenuTrigger>
      <MenuContent className="w-[411px] max-w-[calc(100vw-16px)]">
        <MenuLabel>{running > 0 ? t('jobs.menuRunning') : t('jobs.nothingRuns')}</MenuLabel>
        {data.running.slice(0, 4).map((j) => (
          <div key={j.id} className="flex items-baseline gap-2.5 px-3 py-1">
            <span aria-hidden="true" className="size-2.5 shrink-0 bg-accent" />
            <span className="min-w-0 flex-1">
              <span className="block truncate font-medium">{jobTitle(t, j)}</span>
              <span className="block text-14 text-ink-2">{t(`jobs.kind.${j.kind}`)}</span>
            </span>
            <span className="shrink-0 text-14 text-ink-2">{sinceShort(j.at)}</span>
          </div>
        ))}
        {waiting > 0 && <div className="px-3 py-1 text-ink-2">{t('jobs.menuWaiting', { count: waiting })}</div>}
        <MenuSeparator />
        {last && (
          <div className="px-3 py-1.5">
            <div className="text-14 text-ink-2">{t('jobs.menuLast')}</div>
            <div className="flex items-baseline gap-2"><span className="min-w-0 flex-1 truncate font-medium">{jobTitle(t, last)}</span><span className="shrink-0 text-14 text-ink-2">{sinceShort(last.at)}</span></div>
            <JobResult job={last} />
          </div>
        )}
        {next && (
          <div className="px-3 py-1.5">
            <div className="text-14 text-ink-2">{t('jobs.menuNext')}</div>
            <div className="flex items-baseline gap-2"><span className="min-w-0 flex-1 truncate font-medium">{t(`jobs.schedule.${next.id}`)}</span><span className="shrink-0 text-14 text-ink-2">{untilShort(next.next_at)}</span></div>
          </div>
        )}
        <MenuSeparator />
        <MenuItem className="font-medium text-accent" onSelect={() => void navigate({ to: '/jobs' as '/feeds' })}>{t('jobs.menuAll')}</MenuItem>
      </MenuContent>
    </Menu>
  );
}
