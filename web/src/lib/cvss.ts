/** One metric of a CVSS vector in words. */
export interface CvssMetric { code: string; name: string; value: string }

type Names = Record<string, [name: string, values: Record<string, string>]>;
const HLN = { H: 'High', L: 'Low', N: 'None' };

// The base metrics and those of the threat (temporal in version 3) with their values, as the FIRST specifications of CVSS 3.1 and 4.0 name them.
const V3: Names = {
  AV: ['Attack vector', { N: 'Network', A: 'Adjacent network', L: 'Local', P: 'Physical' }],
  AC: ['Attack complexity', { L: 'Low', H: 'High' }],
  PR: ['Privileges required', { N: 'None', L: 'Low', H: 'High' }],
  UI: ['User interaction', { N: 'None', R: 'Required' }],
  S: ['Scope', { U: 'Unchanged', C: 'Changed' }],
  C: ['Confidentiality', HLN],
  I: ['Integrity', HLN],
  A: ['Availability', HLN],
  E: ['Exploit code maturity', { H: 'High', F: 'Functional', P: 'Proof of concept', U: 'Unproven' }],
  RL: ['Remediation level', { U: 'Unavailable', W: 'Workaround', T: 'Temporary fix', O: 'Official fix' }],
  RC: ['Report confidence', { C: 'Confirmed', R: 'Reasonable', U: 'Unknown' }],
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
  E: ['Exploit maturity', { A: 'Attacked', P: 'Proof of concept', U: 'Unreported' }],
};

export interface CvssReading {
  version?: string;
  metrics: CvssMetric[];
  /** Codes that are in the vector and have no words here, for example the environmental ones. */
  others: string[];
  /** The two parts of the base score, to one decimal. Only version 3 has them. */
  impact?: number;
  exploitability?: number;
}

/**
 * A vector without the metrics that are "Not Defined" (X). The specifications read a metric that is left out the same
 * way, and NVD writes about twenty of them after every vector of version 4.
 */
export function shortCvss(vector: string): string {
  return vector.split('/').filter((p) => !/^[A-Z]+:X$/.test(p)).join('/');
}

/**
 * The version of a vector and its metrics in words. A vector of another version is not translated: the same letters
 * mean something else there, and the vector itself is shown.
 */
export function readCvss(vector: string | undefined): CvssReading {
  const m = /^CVSS:(\d+\.\d+)\/(.+)$/.exec(shortCvss(vector ?? ''));
  if (!m) return { metrics: [], others: [] };
  const [, version = '', rest = ''] = m;
  const v3 = version.startsWith('3.');
  const names = v3 ? V3 : version === '4.0' ? V4 : undefined;
  if (!names) return { version, metrics: [], others: [] };
  const given = new Map(rest.split('/').map((p) => p.split(':') as [string, string]));
  return {
    version,
    metrics: Object.entries(names).flatMap(([code, [name, values]]) => {
      const v = given.get(code);
      return v ? [{ code, name, value: values[v] ?? v }] : [];
    }),
    others: [...given].filter(([code]) => !names[code]).map(([code, v]) => `${code}:${v}`),
    ...(v3 ? subscores(given) : {}),
  };
}

// The constants of the metrics: CVSS 3.1 specification, section 7.4, table 16. Version 3.0 has the same.
const WEIGHT: Record<string, Record<string, number>> = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  PR: { N: 0.85, L: 0.62, H: 0.27 },
  PR_CHANGED: { N: 0.85, L: 0.68, H: 0.5 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
};

/** The equations of section 7.1. Nothing is said when a metric is missing or has a value that the table does not know. */
function subscores(given: Map<string, string>): Pick<CvssReading, 'impact' | 'exploitability'> {
  const scope = given.get('S');
  if (scope !== 'U' && scope !== 'C') return {};
  const changed = scope === 'C';
  const w = (code: string, table = code) => WEIGHT[table]?.[given.get(code) ?? ''] ?? NaN;
  const iss = 1 - (1 - w('C', 'CIA')) * (1 - w('I', 'CIA')) * (1 - w('A', 'CIA'));
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const exploitability = 8.22 * w('AV') * w('AC') * w('PR', changed ? 'PR_CHANGED' : 'PR') * w('UI');
  if (Number.isNaN(impact) || Number.isNaN(exploitability)) return {};
  return { impact: oneDecimal(Math.max(0, impact)), exploitability: oneDecimal(exploitability) };
}

const oneDecimal = (n: number) => Math.round(n * 10) / 10;

/** The word for a score, by the rating scale of its CVSS version (2.0 has no critical rating). */
export function cvssRating(score: number, vector?: string): 'critical' | 'high' | 'medium' | 'low' | 'none' {
  const v = vector?.trim() ?? '';
  const isV2 =
    /^CVSS:2\.0\//i.test(v) ||
    (!/^CVSS:/i.test(v) && /(?:^|\/)AV:[LAN]\//.test(v) && /(?:^|\/)AC:[HML]\//.test(v) && /(?:^|\/)Au:[MSN]\//.test(v));
  if (isV2) {
    if (score >= 7) return 'high';
    if (score >= 4) return 'medium';
    return score > 0 ? 'low' : 'none';
  }
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  return score > 0 ? 'low' : 'none';
}
