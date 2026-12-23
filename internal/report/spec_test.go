package report

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	sp, err := Parse([]byte(`{"title":" Monthly ","schedule":"0 7 1 * *","connectors":["mail"],"applications":["a","b"]}`))
	if err != nil || sp.Title != "Monthly" || sp.Days != DefaultDays || len(sp.Applications) != 2 {
		t.Fatalf("%+v %v", sp, err)
	}
	for _, ok := range []string{"@daily", "@weekly", "@yearly", "30 6 * * 1-5", "0 0 29 2 *"} {
		if _, err := Parse([]byte(fmt.Sprintf(`{"schedule":%q,"connectors":["m"]}`, ok))); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	many, _ := json.Marshal(strings.Fields(strings.Repeat("x ", 11)))
	for in, want := range map[string]string{
		`{"connectors":["m"]}`:                                                                "spec.schedule",
		`{"schedule":"* 7 1 * *","connectors":["m"]}`:                                         "more than once a day",
		`{"schedule":"@hourly","connectors":["m"]}`:                                           "more than once a day",
		`{"schedule":"0 7,19 * * *","connectors":["m"]}`:                                      "more than once a day",
		`{"schedule":"0 0 31 2 *","connectors":["m"]}`:                                        "on no day",
		`{"schedule":"@daily"}`:                                                               "spec.connectors",
		`{"schedule":"@daily","connectors":[]}`:                                               "spec.connectors",
		`{"schedule":"@daily","connectors":[" "]}`:                                            "a name is empty",
		`{"schedule":"@daily","connectors":["m","m"]}`:                                        "twice",
		`{"schedule":"@daily","connectors":["m"],"applications":["a",""]}`:                    "a name is empty",
		`{"schedule":"@daily","connectors":["m"],"days":6}`:                                   "spec.days",
		`{"schedule":"@daily","connectors":["m"],"days":181}`:                                 "spec.days",
		`{"schedule":"@daily","connectors":["m"],"to":["x@y.z"]}`:                             "unknown field",
		`{"schedule":"@daily","connectors":["m"]} {}`:                                         "something follows",
		`{"schedule":"@daily","connectors":` + string(many) + `}`:                             "spec.connectors",
		`{"title":"` + strings.Repeat("é", 121) + `","schedule":"@daily","connectors":["m"]}`: "spec.title",
	} {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, not %q", in, err, want)
		}
	}
}

func TestDue(t *testing.T) {
	sp := &Spec{Schedule: "0 7 1 * *"}
	for _, c := range []struct{ since, now, want string }{
		{"2026-01-01T07:00:00Z", "2026-01-31T23:59:59Z", ""},
		{"2026-01-01T07:00:00Z", "2026-02-01T06:59:59Z", ""},
		{"2026-01-01T07:00:00Z", "2026-02-01T07:00:00Z", "2026-02-01T07:00:00Z"},
		{"2026-01-01T06:59:00Z", "2026-01-01T07:00:00Z", "2026-01-01T07:00:00Z"},
		{"2026-01-01T07:00:00Z", "2026-06-10T00:00:00Z", "2026-06-01T07:00:00Z"},
		{"1970-01-01T00:00:00Z", "2026-06-10T00:00:00Z", "2026-06-01T07:00:00Z"},
	} {
		got, ok := sp.Due(at(c.since), at(c.now))
		if ok != (c.want != "") || ok && !got.Equal(at(c.want)) {
			t.Errorf("since %s, at %s: %v %v, not %q", c.since, c.now, got, ok, c.want)
		}
	}
	if !(&Spec{Schedule: "@daily", Suspend: true}).Next(at("2026-01-01T00:00:00Z")).IsZero() {
		t.Error("a suspended one comes next")
	}
}
