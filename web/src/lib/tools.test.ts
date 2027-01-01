import { describe, expect, it } from 'vitest';
import { toolName, toolNames } from './tools';

describe('the name of a tool', () => {
  it.each([
    ['trivy', 'Trivy'], ['cluster:trivy', 'Trivy'], ['ESLint', 'ESLint'], ['sarif:codeql', 'CodeQL'], ['kubebench', 'kube-bench'],
    ['generic:our own scanner', 'our own scanner'], ['acme-scan', 'acme-scan'], ['cluster:', 'cluster:'], ['other:trivy', 'other:trivy'], ['', ''],
  ])('%s is %s', (family, name) => expect(toolName(family)).toBe(name));

  it('treats prototype property names as unknown scanners instead of returning objects', () => {
    for (const proto of ['__proto__', 'constructor', 'toString', 'hasOwnProperty']) {
      expect(typeof toolName(proto)).toBe('string');
      expect(toolName(proto)).toBe(proto);
    }
  });

  it('says a tool once, though its clean runs are recorded under its parser', () => {
    expect(toolNames(['trivy', 'gitleaks', 'cluster:trivy'])).toEqual(['Trivy', 'Gitleaks']);
    expect(toolNames([])).toEqual([]);
  });
});
