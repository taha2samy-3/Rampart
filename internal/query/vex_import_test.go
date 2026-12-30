package query_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/query"
	"rampart/internal/vex"
)

// vexRig is an API over the memory store with one application, for what a VEX import says and does.
type vexRig struct {
	t      *testing.T
	store  *ingest.MemoryStore
	mux    *http.ServeMux
	authn  *auth.Authenticator
	tenant uuid.UUID
	app    uuid.UUID
	admin  string
}

func newVEXRig(t *testing.T) *vexRig {
	t.Helper()
	st := ingest.NewMemoryStore()
	r := &vexRig{t: t, store: st, mux: http.NewServeMux(), authn: auth.NewAuthenticatorWithStore(st), tenant: domain.NewID(), app: domain.NewID()}
	r.admin = r.authn.DefaultAdminToken(r.tenant)
	query.NewAPIWithAuth(st, nil, r.authn).RegisterRoutes(r.mux)
	return r
}

func (r *vexRig) add(cve, purl string) *domain.Finding {
	r.t.Helper()
	now := time.Now().UTC()
	f := &domain.Finding{
		ID: domain.NewID(), TenantID: r.tenant, ApplicationID: r.app, AssetID: domain.NewID(), FindingKey: cve + purl, RuleID: cve, VulnerabilityID: &cve,
		Title: cve, Severity: domain.SeverityHigh, State: domain.StateOpen, Location: domain.Location{Package: &domain.PackageLocation{Purl: purl}},
		FirstSeen: now, LastSeen: now, Version: 1,
	}
	if err := r.store.UpsertFindings(context.Background(), r.tenant, []*domain.Finding{f}); err != nil {
		r.t.Fatal(err)
	}
	return f
}

func (r *vexRig) state(f *domain.Finding) domain.FindingState {
	r.t.Helper()
	got, _, err := r.store.GetFinding(context.Background(), r.tenant, f.ID)
	if err != nil {
		r.t.Fatal(err)
	}
	return got.State
}

func (r *vexRig) send(token, q string, body []byte) (int, query.VEXImportReport, string) {
	req := httptest.NewRequest("POST", "/api/v1/vex"+q, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	r.mux.ServeHTTP(rec, req)
	var rep query.VEXImportReport
	_ = json.Unmarshal(rec.Body.Bytes(), &rep)
	return rec.Code, rep, rec.Body.String()
}

// both sends the document as a preview and then for real, and fails when they do not say the same.
func (r *vexRig) both(doc []byte) query.VEXImportReport {
	r.t.Helper()
	code, said, body := r.send(r.admin, "?dryRun=true", doc)
	if code != http.StatusOK || !said.DryRun {
		r.t.Fatalf("preview: %d %s", code, body)
	}
	code, did, body := r.send(r.admin, "", doc)
	if code != http.StatusOK || did.DryRun {
		r.t.Fatalf("import: %d %s", code, body)
	}
	said.DryRun = false
	if !reflect.DeepEqual(said, did) {
		r.t.Errorf("the preview said\n%+v\nand the import did\n%+v", said, did)
	}
	return did
}

func vexStatement(cve, purl, status, more string) string {
	return fmt.Sprintf(`{"vulnerability":{"name":%q},"products":[{"@id":%q}],"status":%q%s}`, cve, purl, status, more)
}

func vexDocument(statements ...string) []byte {
	return []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://acme.example/vex/1","author":"supplier","timestamp":"2026-12-01T00:00:00Z","version":1,"statements":[` + strings.Join(statements, ",") + `]}`)
}

func TestVEXImport_PreviewSaysWhatTheImportDoes(t *testing.T) {
	r := newVEXRig(t)
	a, b, untouched := r.add("CVE-2099-1", "pkg:npm/lodash@4.17.20"), r.add("CVE-2099-2", "pkg:npm/%40babel/core@7.1.0"), r.add("CVE-2099-3", "pkg:npm/ms@2.0.0")
	doc := vexDocument(
		vexStatement("CVE-2099-1", "pkg:npm/lodash@4.17.20", "not_affected", `,"justification":"vulnerable_code_not_present"`),
		vexStatement("CVE-2099-2", "pkg:npm/%40babel/core", "fixed", ""),
		vexStatement("CVE-2099-9", "pkg:npm/lodash", "fixed", ""),
		vexStatement("CVE-2099-3", "pkg:npm/ms", "perhaps", ""),
	)

	code, said, _ := r.send(r.admin, "?dryRun=true", doc)
	if code != http.StatusOK || r.state(a) != domain.StateOpen || r.state(b) != domain.StateOpen {
		t.Fatalf("a preview must change nothing: %d %s %s", code, r.state(a), r.state(b))
	}
	want := []query.VEXChange{
		{FindingID: a.ID.String(), Vulnerability: "CVE-2099-1", Package: "lodash", Version: "4.17.20", From: domain.StateOpen, To: domain.StateNotAffected, Justification: "vulnerable_code_not_present"},
		{FindingID: b.ID.String(), Vulnerability: "CVE-2099-2", Package: "@babel/core", Version: "7.1.0", From: domain.StateOpen, To: domain.StateFixed},
	}
	if !reflect.DeepEqual(said.Changes, want) {
		t.Errorf("changes\n%+v, want\n%+v", said.Changes, want)
	}
	if said.Applied != 2 || len(said.Unmatched) != 1 || len(said.Rejected) != 1 || !strings.Contains(said.Rejected[0].Reason, "perhaps") {
		t.Errorf("report: %+v", said)
	}

	r.both(doc)
	if r.state(a) != domain.StateNotAffected || r.state(b) != domain.StateFixed || r.state(untouched) != domain.StateOpen {
		t.Errorf("after the import: %s %s %s", r.state(a), r.state(b), r.state(untouched))
	}
	if again := r.both(doc); again.Applied != 0 || again.Unchanged != 2 || len(again.Changes) != 0 {
		t.Errorf("the same document again: %+v", again)
	}
}

// Two statements about one finding are one decision: the later one, whatever their order in the file.
func TestVEXImport_TwoStatementsAboutOneFinding(t *testing.T) {
	const purl = "pkg:npm/lodash@4.17.20"
	late := vexStatement("CVE-2099-1", purl, "fixed", `,"timestamp":"2026-12-03T00:00:00Z"`)
	early := vexStatement("CVE-2099-1", purl, "not_affected", `,"justification":"component_not_present","timestamp":"2026-12-02T00:00:00Z"`)
	for name, doc := range map[string][]byte{"early first": vexDocument(early, late), "late first": vexDocument(late, early)} {
		t.Run(name, func(t *testing.T) {
			r := newVEXRig(t)
			f := r.add("CVE-2099-1", purl)
			rep := r.both(doc)
			if rep.Applied != 1 || rep.Matched != 1 || len(rep.Failed) != 0 || len(rep.Changes) != 1 {
				t.Fatalf("one finding was decided, not %d: %+v", rep.Applied, rep)
			}
			if c := rep.Changes[0]; c.From != domain.StateOpen || c.To != domain.StateFixed || c.Justification != "" {
				t.Errorf("change: %+v in %+v", c, rep)
			}
			if r.state(f) != domain.StateFixed {
				t.Errorf("state: %s", r.state(f))
			}
		})
	}
	t.Run("the same said twice", func(t *testing.T) {
		r := newVEXRig(t)
		r.add("CVE-2099-1", purl)
		if rep := r.both(vexDocument(late, late)); rep.Applied != 1 || rep.Unchanged != 0 {
			t.Errorf("report: %+v", rep)
		}
	})
}

// What a finding may not become is said for each finding, with its package, and a person's later decision stays.
func TestVEXImport_WhatIsNotDecided(t *testing.T) {
	r := newVEXRig(t)
	done, theirs := r.add("CVE-2099-1", "pkg:npm/lodash@4.17.20"), r.add("CVE-2099-2", "pkg:npm/ms@2.0.0")
	for _, f := range []*domain.Finding{done, theirs} {
		req := httptest.NewRequest("PATCH", "/api/v1/findings/"+f.ID.String(), strings.NewReader(`{"state":"not_affected","justification":"component_not_present"}`))
		req.Header.Set("Authorization", "Bearer "+r.admin)
		rec := httptest.NewRecorder()
		r.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("triage: %d %s", rec.Code, rec.Body.String())
		}
	}
	later := time.Now().UTC().Add(2 * time.Minute).Format(time.RFC3339)
	rep := r.both(vexDocument(
		vexStatement("CVE-2099-1", "pkg:npm/lodash", "fixed", `,"timestamp":"`+later+`"`),
		vexStatement("CVE-2099-2", "pkg:npm/ms", "fixed", ""), // of a day before the person decided
	))
	want := []query.VEXFailure{{ID: done.ID.String(), Error: "cannot transition from not_affected to fixed", Vulnerability: "CVE-2099-1", Package: "lodash", Version: "4.17.20"}}
	if rep.Applied != 0 || rep.Stale != 1 || rep.Matched != 2 || !reflect.DeepEqual(rep.Failed, want) {
		t.Errorf("report: %+v", rep)
	}
	if r.state(done) != domain.StateNotAffected || r.state(theirs) != domain.StateNotAffected {
		t.Errorf("states: %s %s", r.state(done), r.state(theirs))
	}
}

// The list of changes has an end; the number does not.
func TestVEXImport_ListIsBoundedAndTheNumberIsNot(t *testing.T) {
	r := newVEXRig(t)
	for i := range 503 {
		r.add("CVE-2099-1", fmt.Sprintf("pkg:npm/lodash@4.17.%d", i))
	}
	rep := r.both(vexDocument(vexStatement("CVE-2099-1", "pkg:npm/lodash", "fixed", ""), vexStatement("CVE-2099-1", "pkg:npm/lodash", "affected", `,"action_statement":"upgrade","timestamp":"2026-12-09T00:00:00Z"`)))
	if rep.Applied != 503 || len(rep.Changes) != 500 {
		t.Errorf("applied %d with %d listed, want 503 with 500", rep.Applied, len(rep.Changes))
	}
	for _, c := range rep.Changes {
		if c.To != domain.StateAffected {
			t.Fatalf("change: %+v", c)
		}
	}
}

func TestVEXImport_Refusals(t *testing.T) {
	r := newVEXRig(t)
	f := r.add("CVE-2099-1", "pkg:npm/lodash@4.17.20")
	good := vexDocument(vexStatement("CVE-2099-1", "pkg:npm/lodash", "fixed", ""))
	viewer, rec, err := auth.GenerateToken(r.tenant, auth.RoleViewer, "viewer", []string{"*"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	r.authn.RegisterToken(viewer, rec)
	big := append(append([]byte{}, good...), bytes.Repeat([]byte(" "), vex.MaxDocument+1-len(good))...)
	for _, tc := range []struct {
		name, token, q string
		body           []byte
		code           int
		says           string
	}{
		{"a member who may not triage", viewer, "", good, http.StatusForbidden, ""},
		{"not even a preview", viewer, "?dryRun=true", good, http.StatusForbidden, ""},
		{"empty", r.admin, "", nil, http.StatusBadRequest, "empty"},
		{"not JSON", r.admin, "", []byte("hello"), http.StatusBadRequest, "not valid JSON"},
		{"a scan report", r.admin, "", []byte(`{"version":"2.1.0","runs":[]}`), http.StatusBadRequest, "not OpenVEX or CycloneDX VEX"},
		{"one byte too large", r.admin, "", big, http.StatusRequestEntityTooLarge, "16 MiB"},
		{"not an application id", r.admin, "?application=shop", good, http.StatusBadRequest, "application"},
	} {
		if code, _, body := r.send(tc.token, tc.q, tc.body); code != tc.code || !strings.Contains(body, tc.says) {
			t.Errorf("%s: %d %s, want %d with %q", tc.name, code, body, tc.code, tc.says)
		}
	}
	if code, rep, _ := r.send(r.admin, "?application="+domain.NewID().String(), good); code != http.StatusOK || rep.Applied != 0 || len(rep.Unmatched) != 1 {
		t.Errorf("another application: %d %+v", code, rep)
	}
	if r.state(f) != domain.StateOpen {
		t.Errorf("nothing above may decide the finding: %s", r.state(f))
	}
	if code, rep, body := r.send(r.admin, "?application="+r.app.String(), big[:vex.MaxDocument]); code != http.StatusOK || rep.Applied != 1 {
		t.Errorf("exactly 16 MiB, for its own application: %d %s", code, body)
	}
}
