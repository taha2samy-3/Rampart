package telemetry_test

import (
	"context"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"rampart/internal/telemetry"
)

// docs/54 W1: one analysis's comparison report adds to the counter by mode and outcome; the agreed ranges are the checked
// ones that neither disagreed nor could not be compared.
func TestVersionComparisonMetric(t *testing.T) {
	p := provider(t)
	read := func() map[string]float64 {
		w := httptest.NewRecorder()
		p.MetricsHandler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
		out := map[string]float64{}
		for _, line := range strings.Split(w.Body.String(), "\n") {
			if !strings.HasPrefix(line, "rampart_matcher_version_comparisons_total{") || !strings.Contains(line, `mode="shadow"`) {
				continue
			}
			for _, o := range []string{"agreed", "disagreed", "not_compared"} {
				if strings.Contains(line, `outcome="`+o+`"`) {
					v, _ := strconv.ParseFloat(line[strings.LastIndex(line, " ")+1:], 64)
					out[o] = v
				}
			}
		}
		return out
	}
	before := read()
	telemetry.RecordVersionComparison(context.Background(), "shadow", 10, 3, 2)
	after := read()
	for outcome, want := range map[string]float64{"agreed": 5, "disagreed": 3, "not_compared": 2} {
		if got := after[outcome] - before[outcome]; got != want {
			t.Errorf("%s: added %v, want %v", outcome, got, want)
		}
	}
}
