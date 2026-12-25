package domain

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseRetentionSpec(t *testing.T) {
	for name, c := range map[string]struct {
		spec    string
		cluster bool
		says    string // empty: accepted
	}{
		"one period":                 {`{"rawReportsDays":30}`, false, ""},
		"for ever":                   {`{"resolvedFindingsDays":0}`, false, ""},
		"sboms":                      {`{"sboms":{"keepPerTrack":0,"maxAgeDays":10}}`, false, ""},
		"logs of the platform":       {`{"eventsDays":365,"auditDays":365}`, true, ""},
		"logs of a tenant":           {`{"auditDays":3650}`, false, "ClusterRetentionPolicy"},
		"timelines of a tenant":      {`{"eventsDays":0}`, false, "ClusterRetentionPolicy"},
		"audit below a year":         {`{"auditDays":364}`, true, "minimum is 365"},
		"resolved below the minimum": {`{"resolvedFindingsDays":179}`, false, "minimum is 180"},
		"negative":                   {`{"occurrencesDays":-1}`, false, "negative"},
		"negative count":             {`{"sboms":{"keepPerTrack":-1}}`, false, "negative"},
		"mistyped":                   {`{"rawReportDays":30}`, false, "unknown field"},
		"text":                       {`{"rawReportsDays":"30d"}`, false, "cannot unmarshal"},
		"nothing":                    {`{}`, false, "sets nothing"},
		"empty sboms":                {`{"sboms":{}}`, false, "sets nothing"},
		"two objects":                {`{"rawReportsDays":30}{}`, false, "one object"},
	} {
		_, err := ParseRetentionSpec([]byte(c.spec), c.cluster)
		if (err == nil) != (c.says == "") || err != nil && !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestResolveRetention(t *testing.T) {
	obj := func(origin, ns, name, spec string, inForce bool) StoredPolicyObject {
		return StoredPolicyObject{Origin: origin, Namespace: ns, Name: name, Spec: json.RawMessage(spec), InForce: inForce}
	}
	cfg := DefaultRetentionPolicy()

	got, err := ResolveRetention(cfg, nil)
	if err != nil || got.Policy != cfg || got.SetBy("auditDays") != RetentionByConfig || len(got.Resources) != 0 {
		t.Fatalf("no resource: %+v %v", got, err)
	}

	got, err = ResolveRetention(cfg, []StoredPolicyObject{
		obj("tenant", "acme", "b", `{"rawReportsDays":5}`, true),
		obj("tenant", "acme", "a", `{"rawReportsDays":14,"sboms":{"maxAgeDays":0}}`, true),
		obj("tenant", "acme", "0-refused", `{"rawReportsDays":-3}`, false),
		obj("cluster", "", "a", `{"rawReportsDays":1}`, true),
		obj("cluster", "", "default", `{"rawReportsDays":60,"auditDays":400,"occurrencesDays":9}`, true),
	})
	if err != nil {
		t.Fatal(err)
	}
	want := cfg
	want.RawReportsDays, want.SBOMs.MaxAgeDays, want.AuditDays, want.OccurrencesDays = 14, 0, 400, 9
	if got.Policy != want {
		t.Errorf("policy = %+v, want %+v", got.Policy, want)
	}
	for field, by := range map[string]string{"rawReportsDays": "tenant", "sboms.maxAgeDays": "tenant", "sboms.keepPerTrack": "configuration",
		"auditDays": "cluster", "occurrencesDays": "cluster", "eventsDays": "configuration"} {
		if got.SetBy(field) != by {
			t.Errorf("%s is set by %s, want %s", field, got.SetBy(field), by)
		}
	}
	if strings.Join(got.Resources, " ") != "cluster/default acme/a" {
		t.Errorf("resources = %v", got.Resources)
	}

	// What cannot be read may not be taken for "nothing was asked": the caller must delete nothing.
	if _, err := ResolveRetention(cfg, []StoredPolicyObject{obj("tenant", "acme", "a", `{"later":1}`, true)}); err == nil || !strings.Contains(err.Error(), "acme/a") {
		t.Errorf("unreadable policy: %v", err)
	}
}
