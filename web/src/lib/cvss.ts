/** One metric of a CVSS vector in words. */
export interface CvssMetric { code: string; name: string; value: string }

type Names = Record<string, [name: string, values: Record<string, string>]>;
const HLN = { H: 'High', L: 'Low', N: 'None' };

// The base metrics and their values, as the FIRST specifications of CVSS 3.1 and 4.0 name them.
const V3: Names = {
  AV: ['Attack vector', { N: 'Network', A: 'Adjacent network', L: 'Local', P: 'Physical' }],
  AC: ['Attack complexity', { L: 'Low', H: 'High' }],
  PR: ['Privileges required', { N: 'None', L: 'Low', H: 'High' }],
  UI: ['User interaction', { N: 'None', R: 'Required' }],
  S: ['Scope', { U: 'Unchanged', C: 'Changed' }],
  C: ['Confidentiality', HLN],
  I: ['Integrity', HLN],
  A: ['Availability', HLN],
};
const V4: Names = {
  AV: ['Attack vector', { N: 'Network', A: 'Adjacent', L: 'Local', P: 'Physical' }],
  AC: ['Attack complexity', { L: 'Low', H: 'High' }],
  AT: ['Attack requirements', { N: 'None', P: 'Present' }],
  PR: ['Privileges required', { N: 'None', L: 'Low', H: 'High' }],
  UI: ['User interaction', { N: 'None', P: 'Passive', A: 'Active' }],
  VC: ['Confidentiality of the vulnerable system', HLN],
  VI: ['Integrity of the vulnerable system', HLN],
  VA: ['Availability of the vulnerable system', HLN],
  SC: ['Confidentiality of other systems', HLN],
  SI: ['Integrity of other systems', HLN],
  SA: ['Availability of other systems', HLN],
};

/**
 * The version of a vector and its base metrics in words. A vector of another version is not translated: the same letters
 * mean something else there, and the vector itself is shown.
 */
export function readCvss(vector: string | undefined): { version?: string; metrics: CvssMetric[] } {
  const m = /^CVSS:(\d+\.\d+)\/(.+)$/.exec(vector ?? '');
  if (!m) return { metrics: [] };
  const [, version = '', rest = ''] = m;
  const names = version.startsWith('3.') ? V3 : version === '4.0' ? V4 : {};
  const given = new Map(rest.split('/').map((p) => p.split(':') as [string, string]));
  return {
    version,
    metrics: Object.entries(names).flatMap(([code, [name, values]]) => {
      const v = given.get(code);
      return v ? [{ code, name, value: values[v] ?? v }] : [];
    }),
  };
}

/** The word for a score, by the rating scale of the CVSS 3.1 and 4.0 specifications. */
export function cvssRating(score: number): 'critical' | 'high' | 'medium' | 'low' | 'none' {
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  return score > 0 ? 'low' : 'none';
}
