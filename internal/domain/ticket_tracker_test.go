package domain

import (
	"strings"
	"testing"
)

func TestParseTicketTrackerSpec(t *testing.T) {
	s, err := ParseTicketTrackerSpec([]byte(`{
		"trackerRef": {"scope": "cluster", "name": "jira-container"},
		"defaultProject": "SEC",
		"ticketing": {"onCritical": true, "minBand": "high", "maxPerHour": 20},
		"twoWaySync": {"enabled": true, "webhookUrl": "https://rampart.example/hooks/jira"}
	}`), "acme-ns")
	if err != nil {
		t.Fatalf("valid spec failed: %v", err)
	}
	if s.TrackerRef.Scope != "cluster" || !s.Ticketing.OnCritical {
		t.Fatalf("unexpected parsed spec: %+v", s)
	}

	// "namespaced" normalizes to "tenant" and inherits resource namespace
	s2, err := ParseTicketTrackerSpec([]byte(`{"trackerRef":{"scope":"namespaced","name":"local-jira"}}`), "acme-ns")
	if err != nil {
		t.Fatalf("namespaced trackerRef failed: %v", err)
	}
	if s2.TrackerRef.Scope != "tenant" || s2.TrackerRef.Namespace != "acme-ns" {
		t.Fatalf("expected tenant/acme-ns, got %+v", s2.TrackerRef)
	}

	cases := []struct {
		name string
		raw  string
		want string
	}{
		{"missing tracker name", `{"trackerRef":{"scope":"cluster"}}`, "trackerRef.name"},
		{"bad scope", `{"trackerRef":{"scope":"global","name":"x"}}`, "trackerRef.scope"},
		{"cross-namespace tenant ref", `{"trackerRef":{"scope":"tenant","namespace":"other-ns","name":"x"}}`, "only target namespace"},
		{"bad minBand", `{"trackerRef":{"name":"x"},"ticketing":{"minBand":"extreme"}}`, "minBand"},
		{"negative maxPerHour", `{"trackerRef":{"name":"x"},"ticketing":{"maxPerHour":-1}}`, "maxPerHour"},
		{"bad webhookUrl", `{"trackerRef":{"name":"x"},"twoWaySync":{"webhookUrl":"ftp://bad"}}`, "webhookUrl"},
	}
	for _, tc := range cases {
		if _, err := ParseTicketTrackerSpec([]byte(tc.raw), "acme-ns"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want error containing %q, got %v", tc.name, tc.want, err)
		}
	}
}

func TestParseTicketTrackerSpec_Mappings(t *testing.T) {
	parse := func(m string) error {
		_, err := ParseTicketTrackerSpec([]byte(`{"trackerRef":{"name":"jira"},"mappings":`+m+`}`), "acme-ns")
		return err
	}
	for _, ok := range []string{`{}`, `{"people":{"Sam@acme.example":"acc"},"teams":{"payments":"PAY"},"severities":{"CRITICAL":"1","low":"4"}}`, `{"people":{"sam@acme.example":""}}`} {
		if err := parse(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"severities":{"urgent":"1"}}`, `{"severities":{"info":"1"}}`, `{"teams":{" ":"PAY"}}`, `{"teams":{"a":"x\ny"}}`} {
		if err := parse(bad); err == nil {
			t.Errorf("%s is accepted", bad)
		}
	}
}
