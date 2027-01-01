import { describe, expect, it } from 'vitest';
import { buildManifest } from './manifest';

describe('buildManifest', () => {
  it('prints no source and no public address when the server has no resource', () => {
    const yaml = buildManifest(null);
    expect(yaml).toContain('kind: ClusterFeed');
    expect(yaml).toContain('egress: "allow"');
    expect(yaml).toContain('storageMode: "lightweight"');
    expect(yaml).not.toMatch(/https?:\/\//);
    expect(yaml).not.toMatch(/\n {2}(kev|epss|nvd|osv|vulnrichment|exploitdb|metasploit|euvd|vulncheckKev|spdxLicenses):/);
  });

  it('prints the sources the resource sets with safe placeholders for redacted URLs and token paths', () => {
    const yaml = buildManifest({
      egress: 'deny',
      storageMode: 'full',
      sourcePrecedence: ['nvd', 'ghsa', 'osv'],
      kev: { url: 'https://mirror.local/kev.json' },
      euvd: { tokenFile: '(set)' },
      osv: { ecosystems: ['PyPI', 'npm'] },
      spdxLicenses: { enabled: true },
      custom: [{ name: 'internal', format: 'cve5', url: 'https://feeds.local/x', pushTokenFile: '/var/run/rampart/feeds/x' }],
    });
    expect(yaml).toContain('egress: "deny"');
    expect(yaml).toContain('storageMode: "full"');
    expect(yaml).toContain('  sourcePrecedence:\n    - "nvd"\n    - "ghsa"\n    - "osv"');
    expect(yaml).toContain('  kev:\n    url: "<restore-original-url>"');
    expect(yaml).toContain('  euvd:\n    tokenFile: "<restore-original-token-file>"');
    expect(yaml).toContain('  osv:\n    ecosystems:\n      - "PyPI"\n      - "npm"');
    expect(yaml).toContain('  spdxLicenses:\n    enabled: true');
    expect(yaml).toContain('    - name: "internal"\n      format: "cve5"\n      url: "<restore-original-url>"');
    expect(yaml).toContain('      pushTokenFile: "/var/run/rampart/feeds/x"');
    expect(yaml).toContain('Restore every <restore-original-*> placeholder before applying');
  });

  it('quotes YAML scalars safely so newlines and quotes cannot inject fields', () => {
    const yaml = buildManifest({
      egress: 'allow',
      osv: { ecosystems: ['npm\ninjected: true'] },
      sourcePrecedence: ['nvd', 'bad"name\nother: x'],
      custom: [{ name: 'feed\n  evil: true', format: 'cve5"x', tokenFile: '/etc/secret\nfoo: bar' }],
    });
    expect(yaml).toContain('      - "npm\\ninjected: true"');
    expect(yaml).toContain('    - "bad\\"name\\nother: x"');
    expect(yaml).toContain('    - name: "feed\\n  evil: true"');
    expect(yaml).toContain('      format: "cve5\\"x"');
    expect(yaml).toContain('      tokenFile: "/etc/secret\\nfoo: bar"');
    expect(yaml.split('\n').some((l) => l.startsWith('injected:'))).toBe(false);
    expect(yaml.split('\n').some((l) => l.startsWith('foo:'))).toBe(false);
  });

  it('prints enabled flag when explicitly configured in the feed resource', () => {
    const yaml = buildManifest({
      egress: 'allow',
      kev: { enabled: false },
      nvd: { enabled: true, url: 'https://mirror.local/nvd' },
      custom: [{ name: 'internal', format: 'intel-jsonl', enabled: false }],
    });
    expect(yaml).toContain('  kev:\n    enabled: false');
    expect(yaml).toContain('  nvd:\n    enabled: true\n    url: "<restore-original-url>"');
    expect(yaml).toContain('    - name: "internal"\n      format: "intel-jsonl"\n      enabled: false');
  });
});
