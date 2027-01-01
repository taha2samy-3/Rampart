const NAME: Record<string, string> = {
  actionlint: 'actionlint', bandit: 'Bandit', checkov: 'Checkov', codeql: 'CodeQL', cyclonedx: 'CycloneDX', 'dependency-check': 'Dependency-Check',
  dependencycheck: 'Dependency-Check', eslint: 'ESLint', gitleaks: 'Gitleaks', gosec: 'gosec', grype: 'Grype', kics: 'KICS', 'kube-bench': 'kube-bench',
  kubebench: 'kube-bench', nuclei: 'Nuclei', openvex: 'OpenVEX', policyreport: 'Policy reports', prowler: 'Prowler', sarif: 'SARIF', semgrep: 'Semgrep', snyk: 'Snyk',
  sonarqube: 'SonarQube', 'sonarqube-hotspots': 'SonarQube hotspots', spdx: 'SPDX', syft: 'Syft', trivy: 'Trivy', trivyoperator: 'Trivy Operator',
  trufflehog: 'TruffleHog', zap: 'ZAP',
};

/**
 * A tool as its makers write it. A run that found nothing is recorded under its parser ("cluster:trivy") and a finding under
 * the tool ("trivy"): both are the same tool to a reader. One that is not known keeps the name it came with.
 */
export function toolName(family: string): string {
  const bare = family.replace(/^(cluster|sarif|generic|mapping):/, '');
  const key = bare.toLowerCase();
  return (Object.hasOwn(NAME, key) ? NAME[key] : undefined) ?? (bare || family);
}

/** The tools of a list, each once, in the order given. */
export function toolNames(families: string[]): string[] {
  return [...new Set(families.map(toolName))];
}
