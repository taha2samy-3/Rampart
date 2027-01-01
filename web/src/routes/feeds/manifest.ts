import type { FeedMirrorSpec } from '@/api/types';

type Sourced = { url?: string; tokenFile?: string; enabled?: boolean; ecosystems?: string[] };

/** The sources a ClusterFeed switches on by naming them, with the url or token file each carries. */
const SOURCES = ['kev', 'epss', 'nvd', 'osv', 'vulnrichment', 'exploitdb', 'metasploit', 'euvd', 'vulncheckKev', 'spdxLicenses'] as const;

const REDACTED_URL = '<restore-original-url>';
const REDACTED_TOKEN_FILE = '<restore-original-token-file>';

function yamlScalar(value: string): string {
  return JSON.stringify(value);
}

function tokenFileLine(key: 'tokenFile' | 'pushTokenFile', value: string, indent: string): string {
  if (value === '(set)') {
    return `${indent}${key}: ${yamlScalar(REDACTED_TOKEN_FILE)} # redacted by server; restore the mounted token path before applying`;
  }
  return `${indent}${key}: ${yamlScalar(value)}`;
}

function urlLine(value: string, indent: string): string {
  return `${indent}url: ${yamlScalar(REDACTED_URL)} # server strips credentials/query from display URLs (${yamlScalar(value)}); restore original URL before applying`;
}

/**
 * The ClusterFeed of what the server really has. Only what the live resource sets is printed: a source listed here is
 * switched on (the optional ones) or counts as a mirror (kev, epss, nvd, osv), and under egress deny a feed that has a url
 * is the only kind still read. Printing the public defaults would undo an air gap and turn on sources nobody chose.
 */
export function buildManifest(mirror: FeedMirrorSpec | null | undefined): string {
  const m = (mirror ?? {}) as Record<string, unknown>;
  const lines = [
    '# ClusterFeed (the ClusterFeedMirror kind is accepted too). Shown: what this server has.',
    '# Name a source to turn it on, give it a url to read it from an internal mirror.',
    '# kev and epss run without any block; nvd needs enabled: true or a tokenFile.',
    '# Warning: URL credentials/queries and tokenFile paths are redacted by the server. Restore every <restore-original-*> placeholder before applying.',
    'apiVersion: rampart.aspm.dev/v1alpha1',
    'kind: ClusterFeed',
    'metadata:',
    '  name: default',
    'spec:',
    `  egress: ${yamlScalar(String(m.egress ?? 'allow'))} # allow | deny: with deny only a feed that has a url (a mirror) is read`,
    `  storageMode: ${yamlScalar(String(m.storageMode ?? 'lightweight'))} # lightweight | full`,
  ];
  const precedence = Array.isArray(m.sourcePrecedence) ? (m.sourcePrecedence as string[]) : [];
  if (precedence.length > 0) {
    lines.push('  sourcePrecedence:');
    for (const p of precedence) lines.push(`    - ${yamlScalar(p)}`);
  }
  for (const key of SOURCES) {
    const v = m[key] as Sourced | undefined;
    if (!v) continue;
    lines.push(`  ${key}:`);
    if (v.enabled !== undefined) lines.push(`    enabled: ${v.enabled}`);
    if (v.url) lines.push(urlLine(v.url, '    '));
    if (v.tokenFile) lines.push(tokenFileLine('tokenFile', v.tokenFile, '    '));
    if (v.ecosystems?.length) {
      lines.push('    ecosystems:');
      for (const eco of v.ecosystems) lines.push(`      - ${yamlScalar(eco)}`);
    }
    if (!v.url && !v.tokenFile && v.enabled === undefined && !v.ecosystems?.length) lines.push('    {}');
  }
  const custom = (m.custom as Array<Sourced & { name: string; format: string; pushTokenFile?: string }> | undefined) ?? [];
  if (custom.length) {
    lines.push('  custom:');
    for (const c of custom) {
      lines.push(`    - name: ${yamlScalar(c.name)}`, `      format: ${yamlScalar(c.format)}`);
      if (c.enabled !== undefined) lines.push(`      enabled: ${c.enabled}`);
      if (c.url) lines.push(urlLine(c.url, '      '));
      if (c.tokenFile) lines.push(tokenFileLine('tokenFile', c.tokenFile, '      '));
      if (c.pushTokenFile) lines.push(tokenFileLine('pushTokenFile', c.pushTokenFile, '      '));
    }
  }
  return lines.join('\n') + '\n';
}
