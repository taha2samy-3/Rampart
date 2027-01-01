import { describe, expect, it } from 'vitest';
import { cvssRating, readCvss, shortCvss } from './cvss';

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
    expect(r.metrics).toHaveLength(12);
    expect(r.metrics.find((m) => m.code === 'UI')?.value).toBe('Passive');
    expect(r.metrics.find((m) => m.code === 'AT')?.value).toBe('Present');
  });
  it('translates nothing that it does not know', () => {
    expect(readCvss(undefined)).toEqual({ metrics: [], others: [] });
    expect(readCvss('AV:N/AC:L/Au:N/C:P/I:P/A:P')).toEqual({ metrics: [], others: [] }); // version 2 has no prefix
    expect(readCvss('CVSS:5.0/AV:N')).toEqual({ version: '5.0', metrics: [], others: [] });
    expect(readCvss('CVSS:3.1/AV:Z').metrics[0]?.value).toBe('Z');
  });
  it('leaves out what is not defined, as NVD writes it after every vector of version 4', () => {
    const nvd = 'CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/S:X/AU:X/R:X/V:X/RE:X/U:X';
    expect(shortCvss(nvd)).toBe('CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N');
    expect(readCvss(nvd).metrics).toHaveLength(11);
    expect(readCvss(nvd).others).toEqual([]);
  });
  it('explains the metrics of the threat, and names the codes that it does not explain', () => {
    const v3 = readCvss('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C/MAV:L/CR:H');
    expect(v3.metrics.slice(-3).map((m) => m.value)).toEqual(['Proof of concept', 'Official fix', 'Confirmed']);
    expect(v3.others).toEqual(['MAV:L', 'CR:H']);
    // The same letter is another word in version 4, and S is the safety there, not the scope.
    const v4 = readCvss('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U/S:P');
    expect(v4.metrics.at(-1)?.value).toBe('Unreported');
    expect(v4.others).toEqual(['S:P']);
  });
  it.each([
    // The parts that NVD publishes beside these vectors: [vector, impact, exploitability].
    ['CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 5.9, 1.8],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 5.9, 3.9],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 6.0, 3.9],
    ['CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:L/A:N', 4.7, 1.6],
    ['CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N', 2.7, 2.3], // a changed scope weighs the privileges otherwise
    ['CVSS:3.0/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H', 5.9, 1.2],
    ['CVSS:3.0/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L', 1.4, 2.5],
    // By the equations: with no impact and a changed scope the formula falls below zero.
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N', 0, 3.9],
  ])('splits the base score of %s', (vector, impact, exploitability) => {
    expect(readCvss(vector)).toMatchObject({ impact, exploitability });
  });
  it('says no part of the score when it cannot know it', () => {
    for (const v of ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/C:H/I:H/A:H', 'CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N']) {
      expect(readCvss(v).impact, v).toBeUndefined();
      expect(readCvss(v).exploitability, v).toBeUndefined();
    }
  });
  it('rates a score by the scale of the specification', () => {
    expect([10, 9, 8.9, 7, 6.9, 4, 3.9, 0.1, 0].map((s) => cvssRating(s))).toEqual(['critical', 'critical', 'high', 'high', 'medium', 'medium', 'low', 'low', 'none']);
    expect(cvssRating(10, 'AV:N/AC:L/Au:N/C:C/I:C/A:C')).toBe('high');
    expect(cvssRating(9.3, 'CVSS:2.0/AV:N/AC:M/Au:N/C:C/I:C/A:C')).toBe('high');
    expect(cvssRating(6.9, 'AV:N/AC:L/Au:N/C:P/I:P/A:P')).toBe('medium');
    expect(cvssRating(9.3, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toBe('critical');
  });
});
