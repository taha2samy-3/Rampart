package domain

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// Two reports of one day have different references: ids that are made in one moment begin alike and end differently.
func TestReportReference(t *testing.T) {
	at := time.Date(2026, 12, 31, 23, 30, 0, 0, time.FixedZone("", -2*3600))
	if got := ReportReference(uuid.MustParse("01a2a51d-0484-720d-a740-0000abcdef12"), at); got != "SR-2027-01-01-ABCDEF12" {
		t.Error(got)
	}
	if a, b := ReportReference(NewID(), at), ReportReference(NewID(), at); a == b {
		t.Errorf("%s twice", a)
	}
}
