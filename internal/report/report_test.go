package report

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func ptr[T any](v T) *T { return &v }

// sample is a tenant with something in every part of the report.
func sample() *Data {
	to := at("2026-12-24T08:00:00Z")
	d := &Data{Title: "Monthly security report", Tenant: "Acme", From: to.AddDate(0, 0, -30), To: to, Link: "https://rampart.example.com"}
	d.Open = map[string]int{"critical": 12, "high": 61, "medium": 240, "low": 99}
	d.OpenBefore, d.Posture, d.NotScanned = 447, 684, 2
	d.Changes = domain.Changes{New: 58, Reopened: 4, Fixed: 93}
	d.SLA = domain.SLAStanding{Within: 81, Late: 9, Breached: 8, Adherence: ptr(81.0 / 98)}
	for i := range 30 {
		d.Trend = append(d.Trend, domain.TrendPoint{Day: d.From.AddDate(0, 0, i+1), Open: 447 - i + (i*7)%9})
	}
	finding := func(title, band, app string, score, due int) domain.ReportFinding {
		return domain.ReportFinding{ID: uuid.New(), Title: title, Band: band, Application: app, Score: score, Due: ptr(to.AddDate(0, 0, due))}
	}
	d.Exploited = []domain.ReportFinding{
		finding("CVE-2021-44228: remote code execution in log4j-core through a lookup in a logged message, in every version before 2.15.0", "critical", "Payments API", 980, -3),
		finding("CVE-2023-44487: HTTP/2 rapid reset", "high", "بوابة الدفع", 871, 4),
	}
	d.ExploitedTotal = 2
	d.Overdue = append([]domain.ReportFinding{}, d.Exploited[0], finding("Hard-coded AWS key", "critical", "Web shop", 930, -9))
	d.OverdueTotal = 8
	for i := range 10 {
		d.Top = append(d.Top, finding("SQL injection in the search of orders", "high", "Web shop", 860-i*7, 12+i))
	}
	d.Top[9].Due = nil
	names := []string{"Payments API", "Web shop", "بوابة الدفع (نسخة 2)", "Склад", "Mobile back end", "Warehouse"}
	for i, n := range names {
		a := domain.AppSummary{ID: uuid.New(), Name: n, Open: map[string]int{"critical": 6 - i, "high": 20 - i*3, "medium": 40, "low": 12}, SLABreached: max(0, 4-2*i), LastScan: ptr(to.AddDate(0, 0, -i*4))}
		d.ReportFacts.Applications = append(d.ReportFacts.Applications, a)
	}
	d.ReportFacts.Applications[5].LastScan = nil
	d.Campaigns = []domain.FindingGroup{
		{Name: "Exploited vulnerabilities first", DueOn: "2027-01-04", Progress: domain.GroupProgress{Open: 9, InProgress: 6, Fixed: 22, Dismissed: 3}},
		{Name: "Rotate the leaked keys", DueOn: "2026-12-21", Progress: domain.GroupProgress{Open: 3, Fixed: 5}},
	}
	return d
}

func render(t *testing.T, d *Data) []byte {
	t.Helper()
	b, err := Render(d)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(b, []byte("%PDF-")) || !bytes.Contains(b[len(b)-16:], []byte("%%EOF")) {
		t.Fatal("not a whole PDF")
	}
	return b
}

func TestRender_Sample(t *testing.T) {
	b := render(t, sample())
	if len(b) > 400<<10 {
		t.Errorf("%d bytes: too large to send by mail to many people", len(b))
	}
	if out := os.Getenv("RAMPART_REPORT_SAMPLE"); out != "" {
		if err := os.WriteFile(out, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d := sample()
	for _, f := range d.Top {
		if !strings.HasPrefix(f.Title, "SQL") {
			t.Error("the data was changed")
		}
	}
}
