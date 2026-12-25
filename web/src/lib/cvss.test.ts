import { describe, expect, it } from 'vitest';
import { cvssRating, readCvss } from './cvss';

describe('CVSS vectors in words', () => {
  it('reads the base metrics of version 3', () => {
    const r = readCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N');
    expect(r.version).toBe('3.1');
    expect(r.metrics.map((m) => `${m.name}: ${m.value}`)).toEqual([
      'Attack vector: Network', 'Attack complexity: Low', 'Privileges required: None', 'User interaction: Required',
      'Scope: Changed', 'Confidentiality: High', 'Integrity: Low', 'Availability: None',
    ]);
  });
  it('reads version 4 by its own names: P means passive there, and there is no scope', () => {
    const r = readCvss('CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A');
    expect(r.version).toBe('4.0');
    expect(r.metrics).toHaveLength(11);
    expect(r.metrics.find((m) => m.code === 'UI')?.value).toBe('Passive');
    expect(r.metrics.find((m) => m.code === 'AT')?.value).toBe('Present');
  });
  it('translates nothing that it does not know', () => {
    expect(readCvss(undefined)).toEqual({ metrics: [] });
    expect(readCvss('AV:N/AC:L/Au:N/C:P/I:P/A:P')).toEqual({ metrics: [] }); // version 2 has no prefix
    expect(readCvss('CVSS:5.0/AV:N')).toEqual({ version: '5.0', metrics: [] });
    expect(readCvss('CVSS:3.1/AV:Z').metrics[0]?.value).toBe('Z');
  });
  it('rates a score by the scale of the specification', () => {
    expect([10, 9, 8.9, 7, 6.9, 4, 3.9, 0.1, 0].map(cvssRating)).toEqual(['critical', 'critical', 'high', 'high', 'medium', 'medium', 'low', 'low', 'none']);
  });
});
