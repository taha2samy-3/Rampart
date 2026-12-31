package query_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"rampart/internal/auth"
	"rampart/internal/compliance"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/query"
	"rampart/internal/store"

	"github.com/google/uuid"
)

// fwStore gives the API a tenant framework with a logo address, and the readings an evaluation needs.
type fwStore struct {
	*ingest.MemoryStore
	specs  []store.StoredFramework
	scopes map[uuid.UUID][]string
	open   map[string]int // control id -> open findings (in "high")
	// deadlines, when set, makes the store answer ControlDeadlines (the PostgreSQL store does): control id -> its deadlines.
	deadlines map[string]store.ControlDeadline
	attested  []store.Attestation // what AddAttestation was given, newest first
	retried   []uuid.UUID
	snapshot  []byte // what ComplianceSnapshot returns
	canRetry  bool
	passes    int // over the findings
}

func (s *fwStore) ControlDeadlines(_ context.Context, _ uuid.UUID, _ []uuid.UUID, cs []store.ControlMatch) (map[string]store.ControlDeadline, error) {
	out := map[string]store.ControlDeadline{}
	for _, c := range cs {
		out[c.ID] = s.deadlines[c.ID]
	}
	return out, nil
}

func (s *fwStore) RetryFailedAttestationTicket(_ context.Context, _ uuid.UUID, id uuid.UUID) (bool, error) {
	s.retried = append(s.retried, id)
	return s.canRetry, nil
}

func (s *fwStore) DistinctFindings(_ context.Context, _ uuid.UUID, _ []uuid.UUID, cs []store.ControlMatch) (store.FindingTotals, error) {
	var t store.FindingTotals
	for _, c := range cs {
		d := s.deadlines[c.ID]
		t.Open += d.Open
		t.Overdue += d.Overdue
	}
	return t, nil
}

func (s *fwStore) ListComplianceFrameworks(context.Context, uuid.UUID) ([]store.StoredFramework, error) {
	return s.specs, nil
}
func (s *fwStore) ApplicationComplianceScopes(context.Context, uuid.UUID) (map[uuid.UUID][]string, error) {
	return s.scopes, nil
}
func (s *fwStore) ControlCounts(_ context.Context, _ uuid.UUID, _ []uuid.UUID, cs []store.ControlMatch) (map[string]store.ControlCount, error) {
	out := map[string]store.ControlCount{}
	for _, c := range cs {
		out[c.ID] = store.ControlCount{Open: map[string]int{"high": s.open[c.ID]}}
	}
	return out, nil
}
func (s *fwStore) ControlsByApplication(_ context.Context, _ uuid.UUID, apps []uuid.UUID, cs []store.ControlMatch) (map[uuid.UUID]map[string]store.ControlReading, error) {
	s.passes++
	out := map[uuid.UUID]map[string]store.ControlReading{}
	for _, a := range apps {
		out[a] = map[string]store.ControlReading{}
		for _, c := range cs {
			_, id, _ := strings.Cut(c.ID, "\x00")
			if n := s.open[id]; n > 0 { // as the database: what nothing bears on is not there
				out[a][c.ID] = store.ControlReading{Count: store.ControlCount{Open: map[string]int{"high": n}}, Deadline: s.deadlines[id]}
			}
		}
	}
	return out, nil
}
func (s *fwStore) RecentScans(_ context.Context, _ uuid.UUID, apps []uuid.UUID, _ time.Time) ([]store.ScanEvidence, error) {
	var out []store.ScanEvidence
	for _, a := range apps {
		out = append(out, store.ScanEvidence{App: a, Family: "semgrep", At: time.Now()}, store.ScanEvidence{App: a, Family: "trivy", At: time.Now()})
	}
	return out, nil
}
func (s *fwStore) FamilyFindingCategories(context.Context, uuid.UUID) (map[string][]string, error) {
	return map[string][]string{"semgrep": {"sast"}, "trivy": {"sca"}}, nil
}
func (s *fwStore) Attestations(context.Context, uuid.UUID, string) ([]store.Attestation, error) {
	return s.attested, nil
}
func (s *fwStore) AddAttestation(_ context.Context, _ uuid.UUID, a store.Attestation) error {
	s.attested = append([]store.Attestation{a}, s.attested...)
	return nil
}
func (s *fwStore) SaveComplianceSnapshot(context.Context, uuid.UUID, string, time.Time, []byte) error {
	return nil
}
func (s *fwStore) ComplianceSnapshot(context.Context, uuid.UUID, string, time.Time) ([]byte, error) {
	if s.snapshot != nil {
		return s.snapshot, nil
	}
	return nil, store.ErrNoSnapshot
}
func (s *fwStore) ComplianceSnapshotDays(context.Context, uuid.UUID, string, int) ([]time.Time, error) {
	return nil, nil
}

func spec(name, logo, scope string, controls string) store.StoredFramework {
	sc := ""
	if scope != "" {
		sc = `,"appliesTo":{"complianceScope":"` + scope + `"}`
	}
	lg := ""
	if logo != "" {
		lg = `,"logoUrl":"` + logo + `"`
	}
	return store.StoredFramework{Origin: "tenant", Name: name,
		Spec: []byte(`{"displayName":"` + name + `","version":"1"` + lg + sc + `,"controls":[` + controls + `]}`)}
}

const (
	sastControl = `{"id":"SC-1","name":"No injection","match":{"categories":["sast"]}}`
	scaControl  = `{"id":"SC-2","name":"No vulnerable packages","match":{"categories":["sca"]}}`
	dastControl = `{"id":"SC-3","name":"No DAST findings","match":{"categories":["dast"]}}`
)

func setup(t *testing.T, s *fwStore) (*http.ServeMux, string, *query.API) {
	t.Helper()
	tenantID := uuid.MustParse("01931f6a-0000-7000-8000-000000000000")
	authn := auth.NewAuthenticatorWithStore(s.MemoryStore)
	token := authn.DefaultAdminToken(tenantID)
	api := query.NewAPIWithAuth(s, nil, authn)
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)
	return mux, token, api
}

func getAs(mux *http.ServeMux, token, url string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", url, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

const pngBytes = "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89"

func TestAPI_FrameworkLogoIsServedFromThisServer(t *testing.T) {
	s := &fwStore{MemoryStore: ingest.NewMemoryStore(), specs: []store.StoredFramework{
		spec("acme-policy", "https://logos.acme.example/mark.png", "", sastControl),
		spec("plain-policy", "", "", sastControl),
	}}
	mux, token, api := setup(t, s)
	var asked []string
	api.SetLogoFetcher(func(_ context.Context, u string) ([]byte, string, error) {
		asked = append(asked, u)
		return []byte(pngBytes), "image/png", nil
	})

	// The list says where the mark is, on this server, and never gives the address it came from.
	rec := getAs(mux, token, "/api/v1/taxonomies")
	var list struct{ Items []query.TaxonomyInfo }
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &list) != nil {
		t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
	}
	var acme, plain, builtin *query.TaxonomyInfo
	for i := range list.Items {
		switch it := &list.Items[i]; it.ID {
		case "acme-policy":
			acme = it
		case "plain-policy":
			plain = it
		case "owasp-top10-2021":
			builtin = it
		}
	}
	if acme == nil || !strings.HasPrefix(acme.Logo, "/api/v1/taxonomies/acme-policy/logo?v=") {
		t.Fatalf("a framework with a logoUrl is listed with a path on this server: %+v", acme)
	}
	if plain == nil || plain.Logo != "" || builtin == nil || builtin.Logo != "" {
		t.Errorf("a framework with no logoUrl has no logo (the screen draws its own): %+v %+v", plain, builtin)
	}
	if strings.Contains(rec.Body.String(), "logos.acme.example") {
		t.Error("the address of the logo must stay on the server")
	}

	// The mark: served with headers that keep it a picture, and read once.
	for i := 0; i < 3; i++ {
		img := getAs(mux, token, acme.Logo)
		if img.Code != 200 || img.Header().Get("Content-Type") != "image/png" || img.Body.String() != pngBytes {
			t.Fatalf("logo: %d %q", img.Code, img.Header().Get("Content-Type"))
		}
		if img.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(img.Header().Get("Content-Security-Policy"), "sandbox") {
			t.Errorf("the mark must be served with nosniff and a sandbox policy: %v", img.Header())
		}
	}
	if len(asked) != 1 || asked[0] != "https://logos.acme.example/mark.png" {
		t.Errorf("the address is read once, then kept: %v", asked)
	}

	for url, want := range map[string]int{
		"/api/v1/taxonomies/plain-policy/logo": 404, // no logoUrl
		"/api/v1/taxonomies/nope/logo":         404,
	} {
		if rec := getAs(mux, token, url); rec.Code != want {
			t.Errorf("%s: want %d, got %d", url, want, rec.Code)
		}
	}
	if rec := getAs(mux, "", acme.Logo); rec.Code != http.StatusUnauthorized {
		t.Errorf("a logo needs a session: %d", rec.Code)
	}
}

func TestAPI_FrameworkLogoFailureIsAnErrorNotAHang(t *testing.T) {
	s := &fwStore{MemoryStore: ingest.NewMemoryStore(), specs: []store.StoredFramework{spec("acme-policy", "https://logos.acme.example/x.png", "", sastControl)}}
	mux, token, api := setup(t, s)
	calls := 0
	api.SetLogoFetcher(func(context.Context, string) ([]byte, string, error) {
		calls++
		return nil, "", errors.New("the address answered 404")
	})
	for i := 0; i < 3; i++ {
		if rec := getAs(mux, token, "/api/v1/taxonomies/acme-policy/logo"); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "answered 404") {
			t.Fatalf("a dead address is 502 with the reason: %d %s", rec.Code, rec.Body.String())
		}
	}
	if calls != 1 {
		t.Errorf("a failure is remembered for a while, not asked at every view: %d calls", calls)
	}
}

// What an application meets today: every framework that reads it, with the controls clear, open and not read.
func TestAPI_ApplicationCompliance(t *testing.T) {
	appID := domain.NewID()
	s := &fwStore{
		MemoryStore: ingest.NewMemoryStore(),
		specs: []store.StoredFramework{
			spec("a-meets", "", "", sastControl+","+scaControl),
			spec("b-gaps", "https://logos.acme.example/b.png", "", sastControl+","+scaControl),
			spec("c-partial", "", "", sastControl+","+dastControl), // nobody ran a DAST scan
			spec("d-pci-only", "", "pci", sastControl),             // reads only applications that list "pci"
		},
		scopes: map[uuid.UUID][]string{appID: {"internal"}},
		open:   map[string]int{"SC-2": 0},
	}
	tenantID := uuid.MustParse("01931f6a-0000-7000-8000-000000000000")
	if err := s.CreateApplication(context.Background(), &domain.Application{ID: appID, TenantID: tenantID, Slug: "shop", Name: "Shop"}); err != nil {
		t.Fatal(err)
	}
	mux, token, _ := setup(t, s)

	read := func() query.AppCompliance {
		rec := getAs(mux, token, "/api/v1/applications/"+appID.String()+"/compliance")
		var out query.AppCompliance
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		return out
	}
	by := func(o query.AppCompliance) map[string]query.AppFramework {
		m := map[string]query.AppFramework{}
		for _, f := range o.Frameworks {
			m[f.ID] = f
		}
		return m
	}

	got := by(read())
	if f := got["a-meets"]; f.Verdict != "meets" || f.Clear != 2 || f.Open != 0 || f.Controls != 2 {
		t.Errorf("a-meets: %+v", f)
	}
	if f := got["c-partial"]; f.Verdict != "partial" || f.Clear != 1 || f.Unread != 1 {
		t.Errorf("a control with no scan of its kind is not read, and the framework is partial: %+v", f)
	}
	if _, ok := got["d-pci-only"]; ok {
		t.Error("a framework with a scope reads only the applications that list it")
	}
	if out := read(); len(out.NotInScope) != 1 || out.NotInScope[0] != "d-pci-only" {
		t.Errorf("the screen must be able to say why a framework is missing: %v", out.NotInScope)
	}
	if len(got) < 9 { // the three of this test, and the six built in
		t.Errorf("the built-in frameworks read it too: %d", len(got))
	}
	if f := got["b-gaps"]; f.Logo == "" {
		t.Error("the logo path rides along, so the page needs no second request")
	}

	// A finding opens a control. Open is not out of compliance (PCI DSS 6.3.3, Vanta, Drata): while none is past its
	// deadline the control is at risk, and only one past its deadline breaks it.
	s.open["SC-2"] = 3
	later := time.Now().Add(20 * 24 * time.Hour)
	s.deadlines = map[string]store.ControlDeadline{"SC-2": {Open: 3, Earliest: &later}}
	if f := by(read())["b-gaps"]; f.Verdict != "at_risk" || f.AtRisk != 1 || f.Open != 0 || f.Findings != 3 || f.Clear != 1 {
		t.Errorf("b-gaps, no deadline passed: %+v", f)
	}

	// One of its findings has no deadline at all: nothing says when it is late, so the control is not "at risk" (D120).
	mixed := time.Now().Add(5 * 24 * time.Hour)
	s.deadlines = map[string]store.ControlDeadline{"SC-2": {Open: 3, NoDeadline: 1, Earliest: &mixed}}
	if f := by(read())["b-gaps"]; f.Verdict != "gaps" || f.AtRisk != 0 || f.Open != 1 {
		t.Errorf("b-gaps, a finding with no deadline among others: %+v", f)
	}

	soon, past := time.Now().Add(5*24*time.Hour), time.Now().Add(-2*24*time.Hour)
	s.deadlines = map[string]store.ControlDeadline{"SC-2": {Open: 3, Overdue: 0, Earliest: &soon}}
	if f := by(read())["b-gaps"]; f.Verdict != "at_risk" || f.AtRisk != 1 || f.Open != 0 || f.Overdue != 0 || f.EarliestDue == nil || !f.EarliestDue.Equal(soon) || f.Findings != 3 {
		t.Errorf("open but inside the deadline is at risk, with the first date: %+v", f)
	}
	s.deadlines["SC-2"] = store.ControlDeadline{Open: 3, Overdue: 2, Earliest: &past}
	if f := by(read())["b-gaps"]; f.Verdict != "gaps" || f.Open != 1 || f.AtRisk != 0 || f.Overdue != 2 || !f.EarliestDue.Equal(past) {
		t.Errorf("one past its deadline breaks the control: %+v", f)
	}
	// A breached control wins over an at-risk one in the same framework.
	s.open["SC-1"] = 1
	s.deadlines["SC-1"] = store.ControlDeadline{Open: 1, Earliest: &soon}
	if f := by(read())["b-gaps"]; f.Verdict != "gaps" || f.Open != 1 || f.AtRisk != 1 || !f.EarliestDue.Equal(past) {
		t.Errorf("breached and at risk together: %+v", f)
	}
	s.open["SC-1"], s.deadlines = 0, nil
	s.open["SC-2"] = 3
	// The same application is in scope once it lists the scope.
	s.scopes[appID] = []string{"pci"}
	if _, ok := by(read())["d-pci-only"]; !ok {
		t.Error("an application that lists the scope is read by the framework")
	}

	for url, want := range map[string]int{
		"/api/v1/applications/not-a-uuid/compliance":               400,
		"/api/v1/applications/" + uuid.NewString() + "/compliance": 404,
	} {
		if rec := getAs(mux, token, url); rec.Code != want {
			t.Errorf("%s: want %d, got %d", url, want, rec.Code)
		}
	}
	if rec := getAs(mux, "", "/api/v1/applications/"+appID.String()+"/compliance"); rec.Code != http.StatusUnauthorized {
		t.Errorf("no session: %d", rec.Code)
	}
}

var _ = compliance.DefaultWindowDays
