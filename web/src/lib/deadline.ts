import type { TFunction } from 'i18next';
import type { FindingRow } from '@/api/types';
import { absoluteDate, dueShort, relativeDays } from './format';

const OPEN = ['open', 'under_investigation', 'affected'];
export const isOpen = (state: string) => OPEN.includes(state);

/**
 * The deadline of a finding as it stands, by the rule the counts and `sla:breached` follow (D247): only an open finding
 * whose clock runs can be late. One whose clock is stopped (an accepted risk) says so, and a closed one has no deadline
 * left to keep.
 */
export function deadline(row: FindingRow, t: TFunction, now = Date.now()): { text: string; long: string; late: boolean; title?: string } {
  const due = row.sla_due_date;
  const paused = row.finding.sla_paused_at;
  if (due && paused) return { text: t('deadline.paused'), long: t('deadline.pausedSince', { date: absoluteDate(paused) }), late: false, title: t('deadline.pausedSince', { date: absoluteDate(paused) }) };
  if (!isOpen(row.finding.state)) return { text: '', long: '', late: false };
  if (!due) return { text: '', long: t('deadline.none'), late: false };
  const d = dueShort(due, now);
  return {
    text: d.text,
    long: d.late ? t('deadline.overdue', { time: d.text.replace(' late', '') }) : t('deadline.due', { when: relativeDays(due, now) }),
    late: d.late,
    title: absoluteDate(due),
  };
}
