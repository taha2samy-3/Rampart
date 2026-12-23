import type { FindingGroup, GroupProgress } from '@/api/types';

export const NO_PROGRESS: GroupProgress = { open: 0, in_progress: 0, fixed: 0, dismissed: 0 };
export const left = (p: GroupProgress) => p.open + p.in_progress;
export const counted = (p: GroupProgress) => left(p) + p.fixed + p.dismissed;

export const utcDay = (offset = 0) => new Date(Date.now() + offset * 86_400_000).toISOString().slice(0, 10);

export type Standing = 'closed' | 'done' | 'late' | 'due' | 'none';

/** Where a group stands: nothing is guessed from its pace. A campaign ends at the end of its day, in UTC. */
export function standing(g: FindingGroup): Standing {
  const p = g.progress ?? NO_PROGRESS;
  if (g.closed_at) return 'closed';
  if (counted(p) > 0 && left(p) === 0) return 'done';
  if (!g.due_on) return 'none';
  return g.due_on < utcDay() ? 'late' : 'due';
}

/** Whole days from today to the day it ends; negative when it has passed. */
export const daysLeft = (due: string) => Math.round((Date.parse(due) - Date.parse(utcDay())) / 86_400_000);
