package domain_test

import (
	"encoding/json"
	"strings"
	"testing"

	"rampart/internal/domain"
)

// D233: a quota lowers the platform's limit and never raises it; one that is left out changes nothing.
func TestTenantQuotas_OnlyLower(t *testing.T) {
	for name, c := range map[string]struct {
		own      *int64
		platform int64
		want     int64
		isOwn    bool
	}{
		"none":              {nil, 100, 100, false},
		"lower":             {ptr[int64](40), 100, 40, true},
		"the same":          {ptr[int64](100), 100, 100, false},
		"higher":            {ptr[int64](500), 100, 100, false},
		"stored but absurd": {ptr[int64](0), 100, 100, false},
	} {
		q := domain.TenantQuotas{MaxIngestsPerHour: c.own, MaxReportBytes: c.own}
		if got, own := q.UploadsPerHour(c.platform); got != c.want || own != c.isOwn {
			t.Errorf("%s, uploads: %d %v", name, got, own)
		}
		if got, own := q.ReportBytes(c.platform); got != c.want || own != c.isOwn {
			t.Errorf("%s, bytes: %d %v", name, got, own)
		}
	}
	if got, own := (domain.TenantQuotas{MaxIngestsPerHour: ptr[int64](5000)}).UploadsPerHour(0); got != domain.DefaultUploadsPerHour || own {
		t.Errorf("a platform that sets no limit has the default one: %d %v", got, own)
	}
}

func TestTenantQuotas_Validate(t *testing.T) {
	for spec, says := range map[string]string{
		`{}`:                      "",
		`{"maxIngestsPerHour":1}`: "",
		`{"maxReportBytes":1024}`: "",
		`{"maxIngestsPerHour":0}`: "maxIngestsPerHour must be positive",
		`{"maxReportBytes":-1}`:   "maxReportBytes must be positive",
	} {
		var q domain.TenantQuotas
		if err := json.Unmarshal([]byte(spec), &q); err != nil {
			t.Fatal(err)
		}
		if err := q.Validate(); (err == nil) != (says == "") || err != nil && !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v, want %q", spec, err, says)
		}
	}
}
