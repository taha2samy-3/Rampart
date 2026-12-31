package report

import "strings"

// toolNames are the tools as their makers write them; web/src/lib/tools.ts has the same ones.
var toolNames = map[string]string{
	"actionlint": "actionlint", "bandit": "Bandit", "checkov": "Checkov", "codeql": "CodeQL", "cyclonedx": "CycloneDX", "dependency-check": "Dependency-Check",
	"dependencycheck": "Dependency-Check", "eslint": "ESLint", "gitleaks": "Gitleaks", "gosec": "gosec", "grype": "Grype", "kics": "KICS", "kube-bench": "kube-bench",
	"kubebench": "kube-bench", "nuclei": "Nuclei", "openvex": "OpenVEX", "policyreport": "Policy reports", "prowler": "Prowler", "sarif": "SARIF", "semgrep": "Semgrep",
	"snyk": "Snyk", "sonarqube": "SonarQube", "sonarqube-hotspots": "SonarQube hotspots", "spdx": "SPDX", "syft": "Syft", "trivy": "Trivy", "trivyoperator": "Trivy Operator",
	"trufflehog": "TruffleHog", "zap": "ZAP",
}

// ToolName is what people call a scanner family. One that is not known keeps the name it came with.
func ToolName(family string) string {
	bare := family
	for _, p := range []string{"cluster:", "sarif:", "generic:", "mapping:"} {
		if s, ok := strings.CutPrefix(family, p); ok && s != "" {
			bare = s
			break
		}
	}
	if n, ok := toolNames[strings.ToLower(bare)]; ok {
		return n
	}
	return bare
}

// feedNames say what each source of what is known about vulnerabilities is, and what it gives.
var feedNames = map[string][2]string{
	"kev":          {"CISA KEV", "Which vulnerabilities are exploited, and the date by which agencies have to act"},
	"epss":         {"FIRST EPSS", "How likely a vulnerability is to be exploited in the next 30 days"},
	"nvd":          {"NVD", "Description, severity and affected versions of each CVE"},
	"osv":          {"OSV", "Vulnerabilities of packages, and the versions that have them"},
	"vulnrichment": {"CISA Vulnrichment", "What CISA answers about exploitation and impact (SSVC)"},
	"exploitdb":    {"Exploit-DB", "Which vulnerabilities have published exploit code"},
	"metasploit":   {"Metasploit", "Which vulnerabilities have a ready module to attack with"},
	"euvd":         {"ENISA EUVD", "What the European database knows to be exploited"},
	"vulncheck":    {"VulnCheck", "What VulnCheck knows to be exploited"},
}

// FeedName gives the name of a feed and what it is for.
func FeedName(feed string) (name, gives string) {
	if n, ok := feedNames[feed]; ok {
		return n[0], n[1]
	}
	return feed, ""
}
