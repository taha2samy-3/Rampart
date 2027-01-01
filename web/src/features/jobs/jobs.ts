import { useQuery } from '@tanstack/react-query';
import type { TFunction } from 'i18next';
import { get } from '@/api';
import { qk } from '@/api/keys';
import type { components } from '@/api/schema';
import { toolName } from '@/lib/tools';

type Schemas = components['schemas'];
export type Job = Schemas['BackgroundJob'];
export type JobLane = Schemas['JobLane'];
export type ScheduledTask = Schemas['ScheduledTask'];
export type JobsResponse = Schemas['JobsResponse'];

/** Above this interval a task's runs are listed one by one (schedule.Frequent). */
export const FREQUENT_S = 300;

/**
 * The jobs come with the live stream. A notification and a scheduled task say nothing there, so an open page (slow) asks again
 * once a minute, and every few seconds while a task that somebody asked for has not begun.
 */
export const useJobs = (slow = false) => useQuery({
  queryKey: qk.jobs(), queryFn: ({ signal }) => get<JobsResponse>('/api/v1/jobs', { signal }), retry: false,
  refetchInterval: (q) => (!slow ? false : q.state.data?.schedule.some((s) => s.requested_at) ? 5_000 : 60_000),
});

export const sum = (d: JobsResponse, k: 'running' | 'waiting' | 'retrying') => d.lanes.reduce((n, q) => n + q[k], 0);

/** What a job is about: "Trivy report, shop-api". */
export function jobTitle(t: TFunction, j: Job): string {
  const name = j.kind === 'notification' ? j.name : toolName(j.name);
  const what = j.kind === 'report' ? (name ? t('jobs.reportOf', { name }) : t('jobs.report')) : name || t(`jobs.kind.${j.kind}`);
  return j.application_name ? `${what}, ${j.application_name}` : what;
}
