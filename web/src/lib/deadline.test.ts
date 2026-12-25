import { describe, expect, it } from 'vitest';
import type { FindingRow } from '@/api/types';
import i18n from '@/lib/i18n';
import { finding } from '@/test/helpers';
import { deadline } from './deadline';

const NOW = Date.parse('2026-11-14T12:00:00Z');
const row = (over: Record<string, unknown>, due: string | undefined = '2026-11-10T12:00:00Z'): FindingRow => {
  const f = finding(1) as unknown as FindingRow;
  return { ...f, sla_due_date: due, finding: { ...f.finding, state: 'open', ...over } };
};
const read = (r: FindingRow) => deadline(r, i18n.t, NOW);

describe('the deadline of a finding', () => {
  it('is late only while the finding is open and its clock runs', () => {
    for (const state of ['open', 'under_investigation', 'affected']) {
      expect(read(row({ state }))).toMatchObject({ text: '4d late', long: 'overdue by 4d', late: true });
    }
    for (const state of ['fixed', 'not_affected', 'duplicate', 'out_of_scope', 'false_positive']) {
      expect(read(row({ state })), state).toEqual({ text: '', long: '', late: false });
    }
  });

  it('is paused while the risk is accepted, open or not, however long the date has passed', () => {
    for (const state of ['risk_accepted', 'open']) {
      expect(read(row({ state, sla_paused_at: '2026-11-08T12:00:00Z' }))).toMatchObject({ text: 'Paused', long: 'deadline paused since Nov 8, 2026', late: false });
    }
  });

  it('says when it is due, and that there is none', () => {
    expect(read(row({}, '2026-11-17T12:00:00Z'))).toMatchObject({ text: 'in 3d', long: 'due in 3 days', late: false });
    expect(read({ ...row({}), sla_due_date: null })).toMatchObject({ text: '', long: 'no due date', late: false });
    // a pause without a deadline has nothing to pause
    expect(read({ ...row({ sla_paused_at: '2026-11-08T12:00:00Z' }), sla_due_date: undefined })).toMatchObject({ text: '', late: false });
  });
});
