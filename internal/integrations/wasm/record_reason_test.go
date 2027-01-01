package wasm

import (
	"strings"
	"testing"
)

func TestRecordReason(t *testing.T) {
	seen := map[string]bool{}
	for _, code := range []string{reasonWrongShape, reasonMissingField, reasonUnsupported, reasonIncomplete, reasonScanFailed, ""} {
		m := recordReason(code)
		if m == "" || seen[m] {
			t.Errorf("%q: %q", code, m)
		}
		seen[m] = true
	}
	if got := recordReason("AKIA-SECRET"); got != recordReason("") || strings.Contains(got, "SECRET") {
		t.Errorf("an unknown code: %q", got)
	}
}
