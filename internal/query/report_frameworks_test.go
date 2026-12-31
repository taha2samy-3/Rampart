package query_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/query"
	"rampart/internal/store"
	"rampart/internal/workflow"
)

var _ workflow.ReportFrameworks = (*query.API)(nil)

// A report says about each application what its own page says, with the reasons, and reads the findings once for all of them.
func TestReportFrameworks_AsOnThePage(t *testing.T) {
	ctx := context.Background()
	tenant := uuid.MustParse("01931f6a-0000-7000-8000-000000000000")
	shop, bank := domain.NewID(), domain.NewID()
	manual := `{"id":"M-1","name":"Somebody looks","manual":true}`
	later, past := time.Now().Add(20*24*time.Hour), time.Now().Add(-48*time.Hour)
	s := &fwStore{MemoryStore: ingest.NewMemoryStore(),
		specs: []store.StoredFramework{
			spec("a-meets", "", "", sastControl), spec("b-gaps", "", "", sastControl+","+scaControl), spec("Z-partial", "", "", sastControl+","+dastControl+","+manual),
			spec("d-pci-only", "", "pci", sastControl)},
		scopes: map[uuid.UUID][]string{shop: {}, bank: {"pci", "sox"}}, // shop asks for nothing, so it is read by all that are for everybody
		open:   map[string]int{"SC-2": 3}, deadlines: map[string]store.ControlDeadline{"SC-2": {Open: 3, Overdue: 2, Earliest: &past}}}
	for id, name := range map[uuid.UUID]string{shop: "shop", bank: "bank"} {
		if err := s.CreateApplication(ctx, &domain.Application{ID: id, TenantID: tenant, Slug: name, Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	mux, token, api := setup(t, s)
	read := func() map[uuid.UUID]*domain.ReportCompliance {
		t.Helper()
		s.passes = 0
		got, err := api.ReportFrameworks(ctx, tenant, []uuid.UUID{shop, bank}, time.Now().UTC())
		if err != nil || s.passes != 1 {
			t.Fatalf("%d passes over the findings, %v", s.passes, err)
		}
		for _, app := range []uuid.UUID{shop, bank} {
			rec := getAs(mux, token, "/api/v1/applications/"+app.String()+"/compliance")
			var page query.AppCompliance
			if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &page) != nil || app == shop && len(page.Frameworks) != len(got[app].Frameworks) {
				t.Fatalf("the page has %d frameworks, the report %d: %d", len(page.Frameworks), len(got[app].Frameworks), rec.Code)
			}
			for _, f := range got[app].Frameworks {
				i := slices.IndexFunc(page.Frameworks, func(p query.AppFramework) bool { return p.ID == f.ID })
				if i < 0 {
					t.Fatalf("the page does not have %s", f.ID)
				}
				p := page.Frameworks[i]
				if f.Name != p.Name || f.Met != p.Clear || f.AtRisk != p.AtRisk || f.NotMet != p.Open || f.Unknown != p.Unread || f.Met+f.AtRisk+f.NotMet+f.Unknown != p.Controls {
					t.Errorf("the page says %+v, the report %+v", p, f)
				}
				n := 0
				for _, m := range f.Missing {
					n += len(m.Controls)
				}
				if n != f.Unknown || len(f.Broken) != f.AtRisk+f.NotMet {
					t.Errorf("%s: %d controls have a reason, %d are not known; %d of %d are named", f.Name, n, f.Unknown, len(f.Broken), f.AtRisk+f.NotMet)
				}
			}
		}
		return got
	}
	of := func(c *domain.ReportCompliance, id string) *domain.ReportFramework {
		fs := c.Frameworks
		for i := range fs {
			if fs[i].ID == id {
				return &fs[i]
			}
		}
		return nil
	}

	got := read()
	if of(got[shop], "d-pci-only") != nil || of(got[bank], "d-pci-only") == nil {
		t.Error("a framework with a scope is for the applications that list it")
	}
	// bank names what it wants: the built-in frameworks that it does not name are not in its report. pci is the built-in one's name too, but
	// the one that was installed for it is taken.
	if n := len(got[bank].Frameworks); n != 4 || of(got[bank], "a-meets") == nil || of(got[bank], "owasp-top10-2025") != nil {
		t.Errorf("bank: %d frameworks", n)
	}
	if c := got[bank]; !slices.Equal(c.Scope, []string{"pci", "sox"}) || !slices.Equal(c.Unmet, []string{"sox"}) || len(got[shop].Unmet) != 0 {
		t.Errorf("bank asks for %v, and nobody has %v", c.Scope, c.Unmet)
	}
	if f := of(got[shop], "b-gaps"); f.NotMet != 1 || f.Broken[0].ID != "SC-2" || f.Broken[0].AtRisk || !strings.Contains(f.Broken[0].Why, "2 findings are past the deadline") {
		t.Errorf("b-gaps %+v", f)
	}
	f := of(got[shop], "Z-partial")
	if f.Met != 1 || len(f.Missing) != 2 || !strings.Contains(f.Missing[0].Why, "No DAST scan") || f.Missing[1].Controls[0] != "M-1" {
		t.Errorf("Z-partial %+v", f)
	}

	// What is broken comes before what is at risk, whatever its place in the framework.
	s.open["SC-1"] = 1
	s.deadlines["SC-1"] = store.ControlDeadline{Open: 1, Earliest: &later}
	if f := of(read()[shop], "b-gaps"); len(f.Broken) != 2 || f.Broken[0].ID != "SC-2" || !f.Broken[1].AtRisk || f.AtRisk != 1 {
		t.Errorf("at risk and broken together: %+v", f)
	}

	// A person attested the control that no scan can read, for one of the two applications.
	s.attested = []store.Attestation{{ID: uuid.New(), FrameworkID: "Z-partial", ControlID: "M-1", ApplicationID: &shop, Status: "passed", AttestedBy: "qa@acme.example", AttestedAt: time.Now(), ExpiresAt: later}}
	got = read()
	if a, b := of(got[shop], "Z-partial"), of(got[bank], "Z-partial"); len(a.Missing) != 1 || len(b.Missing) != 2 || a.Unknown != b.Unknown-1 {
		t.Errorf("attested for shop: %+v, and for bank: %+v", a, b)
	}

	s.passes = 0
	if got, err := api.ReportFrameworks(ctx, tenant, nil, time.Now()); err != nil || len(got) != 0 || s.passes != 0 {
		t.Errorf("without an application: %v, %v", got, err)
	}
	if _, err := query.NewAPIWithAuth(ingest.NewMemoryStore(), nil, nil).ReportFrameworks(ctx, tenant, []uuid.UUID{shop}, time.Now()); err == nil {
		t.Error("a store that cannot tell must say so: an empty list reads as if no framework applied")
	}
}
