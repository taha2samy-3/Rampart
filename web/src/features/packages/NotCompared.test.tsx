import i18n from '@/lib/i18n';
import { describe, expect, it } from 'vitest';
import { gapLines } from './NotCompared';
import type { Gap, PackageRow } from './packages';

const p = (purl: string, not_compared?: Gap) => ({ purl, name: 'n', version: '1', type: 't', vulnerabilities: 0, not_compared }) as PackageRow;
const lines = (rows: PackageRow[]) => gapLines(rows, i18n.t).map((l) => l.text);

describe('why packages were not compared', () => {
  it('has one line for each reason, the most packages first', () => {
    expect(lines([
      p('pkg:npm/ok@1'),
      p('pkg:deb/debian/a@1', { reason: 'no_release', ecosystem: 'Debian' }),
      p('pkg:deb/debian/b@1', { reason: 'no_data', ecosystem: 'Debian', release: '13' }),
      p('pkg:deb/debian/c@1', { reason: 'no_data', ecosystem: 'Debian', release: '13' }),
      p('pkg:npm/d', { reason: 'no_version' }),
    ])).toEqual([
      '2 packages of Debian 13: its advisories are not loaded.',
      '1 package of Debian: the SBOM does not say of which release.',
      '1 package has no version in the SBOM.',
    ]);
  });
  it('names the kinds that cannot be compared, each once', () => {
    const u: Gap = { reason: 'unsupported' };
    expect(lines([p('pkg:github/actions/checkout@v4', u), p('pkg:generic/x@1', u), p('pkg:github/a/b@v1', u), p('', u)])).toEqual(['4 packages are of a kind that cannot be compared (generic, github).']);
    expect(lines([p('', u)])).toEqual(['1 package is of a kind that cannot be compared.']);
  });
  it('says nothing when all were', () => expect(lines([p('pkg:npm/ok@1')])).toEqual([]));
});
