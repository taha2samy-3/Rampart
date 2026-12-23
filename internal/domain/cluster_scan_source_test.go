package domain

import (
	"strings"
	"testing"
	"time"
)

func clusterScanSpec(change string) string {
	base := `{"cluster":"prod","interval":"10m","reports":[{"group":"reports.example.com","version":"v1alpha1","resources":["vulnerabilityreports"],"parser":"tool"}],` +
		`"tenants":[{"tenant":"shop","namespaceSelector":{"matchLabels":{"team":"shop"}}}],"clusterReportsTenant":"ops"}`
	from, to, _ := strings.Cut(change, " => ")
	return strings.Replace(base, from, to, 1)
}

func TestParseClusterScanSourceSpec(t *testing.T) {
	sp, err := ParseClusterScanSourceSpec([]byte(clusterScanSpec("")))
	if err != nil || sp.Every() != 10*time.Minute || sp.Reports[0].Parser != "tool" || sp.Tenants[0].Tenant != "shop" || sp.ClusterReportsTenant != "ops" {
		t.Fatalf("%+v %v", sp, err)
	}
	for _, ok := range []string{
		`"interval":"10m", => `, `"10m" => "1m"`, `"10m" => "24h"`, `"v1alpha1" => "v2"`, `,"clusterReportsTenant":"ops" => `,
		`"cluster":"prod" => "cluster":"prod","ingestionPolicy":{"closeOldFindings":false}`, `"cluster":"prod" => "cluster":"prod","suspend":true`,
		`["vulnerabilityreports"] => ["vulnerabilityreports","auditreports"]`,
	} {
		if _, err := ParseClusterScanSourceSpec([]byte(clusterScanSpec(ok))); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	many := `["r` + strings.Repeat(`a","r`, MaxClusterReportResources) + `"]`
	for change, says := range map[string]string{
		`"prod" => ""`:                    "cluster:",
		`"prod" => "Prod"`:                "cluster:",
		`"prod" => "a/b"`:                 "cluster:",
		`"10m" => "59s"`:                  "interval:",
		`"10m" => "24h1s"`:                "interval:",
		`"10m" => "often"`:                "interval:",
		`"10m" => "-5m"`:                  "interval:",
		`"reports.example.com" => ""`:     "group",
		`"reports.example.com" => "apps"`: "group",
		`"reports.example.com" => "rbac.authorization.k8s.io"`: "group",
		`"reports.example.com" => "rampart.aspm.dev"`:          "Rampart's own",
		`"reports.example.com" => "a.b/../../x"`:               "group",
		`"v1alpha1" => "latest"`:                               "version",
		`"v1alpha1" => ""`:                                     "version",
		`"tool" => ""`:                                         "parser",
		`"tool" => " tool"`:                                    "parser",
		`["vulnerabilityreports"] => []`:                       "resources",
		`["vulnerabilityreports"] => ["VulnerabilityReport"]`:  "resources",
		`["vulnerabilityreports"] => ["reports/status"]`:       "resources",
		`["vulnerabilityreports"] => ["a","a"]`:                "listed twice",
		`["vulnerabilityreports"] => ` + many:                  "resources",
		`"tenant":"shop" => "tenant":""`:                       "tenants[0].tenant",
		`{"team":"shop"} => {}`:                                "at least one label",
		`"ops" => "Ops"`:                                       "clusterReportsTenant",
		`"cluster":"prod" => "cluster":"prod","ingestionPolicy":{"trackedRefs":["main"]}`:                                                             "trackedRefs",
		`"cluster":"prod" => "cluster":"prod","ingestionPolicy":{"maxClosePercent":101}`:                                                              "ingestionPolicy",
		`"cluster":"prod" => "cluster":"prod","watch":true`:                                                                                           "watch",
		`"parser":"tool"}] => "parser":"tool"},{"group":"reports.example.com","version":"v1","resources":["vulnerabilityreports"],"parser":"other"}]`: "listed twice",
	} {
		if _, err := ParseClusterScanSourceSpec([]byte(clusterScanSpec(change))); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v", change, err)
		}
	}
	for _, bad := range []string{``, `[]`, `{}`, `{"cluster":"prod","reports":[]}`} {
		if _, err := ParseClusterScanSourceSpec([]byte(bad)); err == nil {
			t.Errorf("%q is accepted", bad)
		}
	}
	if (ClusterScanSourceSpec{}).Every() != DefaultClusterScanInterval {
		t.Error("without an interval it is the default")
	}
}

func TestNamespaceSelector(t *testing.T) {
	s := NamespaceSelector{MatchLabels: map[string]string{"team": "a", "tier": ""}}
	for want, labels := range map[bool]map[string]string{true: {"team": "a", "tier": "", "x": "y"}, false: {"team": "a"}} {
		if s.Matches(labels) != want {
			t.Errorf("%v", labels)
		}
	}
	if (NamespaceSelector{}).Matches(map[string]string{"a": "b"}) {
		t.Error("an empty selector would take every namespace")
	}
}
