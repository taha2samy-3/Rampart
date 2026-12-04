import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';
import { groupWords, isNotRecognised, licenceLabel, NO_LICENCE } from './license';

// docs/54 W6, D158: the licence classification moved to the server, as licence groups (ClusterLicenseGroup,
// LicenseGroup). The browser used to carry a list of "permissive" ids and "copyleft" prefixes that nobody could audit
// or change. This guard fails when a screen names a licence group or an SPDX licence id again: the page must read
// the groups from GET /api/v1/license-groups and the component rows.

const root = process.cwd();
const CLASSIFYING = /\b(copyleft|permissive)\b|['"`](?:A|L)?GPL-\d|['"`](?:MIT|Apache-2\.0|BSD-[23]-Clause|MPL-2\.0|ISC)['"`]/i;

function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(ts|tsx)$/.test(p) && !/\.test\.(ts|tsx)$/.test(p) && !p.includes(`${join('src', 'test')}`)) out.push(p);
  }
  return out;
}

describe('licences are not classified in the browser', () => {
  it('no screen names a licence group or an SPDX id', () => {
    const offenders = walk(join(root, 'src'))
      .filter((f) => CLASSIFYING.test(readFileSync(f, 'utf8')))
      .map((f) => relative(root, f));
    expect(offenders).toEqual([]);
  });
});

describe('licence words', () => {
  it('shows the SPDX expression, else the raw strings, else that none was given', () => {
    expect(licenceLabel({ license_expression: 'MIT OR Apache-2.0', licenses: ['MIT OR Apache-2.0'] })).toBe('MIT OR Apache-2.0');
    expect(licenceLabel({ license_expression: null, licenses: ['Custom EULA', 'X'] })).toBe('Custom EULA, X');
    expect(licenceLabel({ license: 'Old, Server' })).toBe('Old, Server');
    expect(licenceLabel({ licenses: ['  '] })).toBe(NO_LICENCE);
  });

  it('names the groups the server gave, or says why there is none', () => {
    expect(groupWords({ license_expression: 'X', license_groups: ['a', 'ns/b'] })).toBe('a, ns/b');
    expect(groupWords({ license_expression: 'X', license_groups: [] })).toBe('In no group');
    expect(groupWords({ licenses: ['Custom'], licenses_not_recognised: ['Custom'] })).toBe('Not recognised');
    expect(groupWords({})).toBe(NO_LICENCE);
    expect(isNotRecognised({ licenses_not_recognised: [] })).toBe(false);
  });
});
