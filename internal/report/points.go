package report

import (
	"cmp"
	"fmt"
	"math"
	"strings"

	"rampart/internal/domain"
	"rampart/internal/risk"
)

// shortReason is the name of a built-in factor in a sum, where its whole reason would be too long. A factor of a policy of one's own keeps
// its name, which is what its author calls it.
var shortReason = map[string]string{
	"KEV": "known to be exploited", "EPSS_HIGH": "likely to be exploited", "EPSS_MODERATE": "may well be exploited", "EXPLOITED_REPORTED": "reported as exploited",
	"EXPLOIT_WEAPONIZED": "a ready exploit exists", "SECRET_VERIFIED": "the secret works", "INTERNET_FACING": "internet-facing", "SENSITIVE_DATA": "sensitive data",
	"APP_CRITICAL": "critical application", "APP_HIGH": "important application", "PRODUCTION_ENV": "in production", "COMPENSATING_CONTROL": "behind a firewall",
}

// Points are the parts of a score as a report prints them.
func Points(b risk.ScoreBreakdown) []domain.ReportPoints {
	out := []domain.ReportPoints{{What: cmp.Or(string(b.BaseSeverity), "unknown") + " severity", Group: "severity", Points: b.BasePoints}}
	for _, f := range b.Factors {
		what, ok := shortReason[f.Name]
		if !ok {
			what = factorName(f.Name)
		}
		if strings.HasPrefix(f.Name, "EPSS") && b.EPSSScore != nil {
			what += fmt.Sprintf(" (EPSS %d%%)", int(math.Round(*b.EPSSScore*100)))
		}
		out = append(out, domain.ReportPoints{What: what, Group: f.Group, Points: f.Points})
	}
	return out
}
