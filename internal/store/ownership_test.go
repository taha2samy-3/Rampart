package store_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/query"
	"rampart/internal/store"
)

// D264, end to end over HTTP: the CODEOWNERS file gives a finding its team, the application's own team has what the file
// does not name, a person can turn the file off and choose the team, and what a person gave to one finding stays.
func TestTeamOwnership(t *testing.T) {
	ctx := context.Background()
	h := newUploadHarness(t)
	h.formatHint = "semgrep"
	uctx := domain.UploadContext{Repository: "github.com/acme/shop", Branch: "main"}
	h.waitRun(h.uploadAndComplete(semgrepReport(
		semgrepResult("rule.a", "src/api/a.go", 3),
		semgrepResult("rule.b", "docs/b.md", 4),
		semgrepResult("rule.c", "vendor/lib/c.go", 5),
	), uctx))
	uid, err := h.sys.UpsertUser(ctx, auth.User{Issuer: "https://idp.example", Subject: "mona-1", Email: "mona@acme.example"})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.sys.UpsertMember(ctx, h.tenant, uid, auth.RoleTriager); err != nil {
		t.Fatal(err)
	}
	app := findingByRule(t, h, "rule.a").ApplicationID
	base := "/api/v1/applications/" + app.String()
	maintainer := h.tokenFor(auth.RoleMaintainer, "lead@acme.example")
	triager := h.tokenFor(auth.RoleTriager, "sara@acme.example")
	viewer := h.tokenFor(auth.RoleViewer, "vic@acme.example")

	// teams is "rule=team/source" of the three findings.
	teams := func() string {
		t.Helper()
		var out []string
		for _, r := range []string{"rule.a", "rule.b", "rule.c"} {
			f := findingByRule(t, h, r)
			out = append(out, r[5:]+"="+f.Team+"/"+f.TeamSource)
		}
		return strings.Join(out, " ")
	}
	want := func(what, w string) {
		t.Helper()
		if got := teams(); got != w {
			t.Fatalf("%s:\n got %s\nwant %s", what, got, w)
		}
	}
	patch := func(token string, body any) (int, query.OwnershipResponse, []byte) {
		t.Helper()
		code, raw := h.callAs(token, "PATCH", base+"/ownership", body, nil)
		var out query.OwnershipResponse
		_ = json.Unmarshal(raw, &out)
		return code, out, raw
	}
	ok := func(token, method, path string, body any) []byte {
		t.Helper()
		code, raw := h.callAs(token, method, path, body, nil)
		if code != http.StatusOK {
			t.Fatalf("%s %s: %d %s", method, path, code, raw)
		}
		return raw
	}

	want("before anything", "a=/ b=/ c=/")
	var o query.OwnershipResponse
	_ = json.Unmarshal(ok(viewer, "GET", base+"/ownership", nil), &o)
	if !o.FromCodeowners || o.AssignedTeam != "" || o.UpdatedAt != nil {
		t.Fatalf("the default is the file, and no chosen team: %+v", o)
	}

	// The file names the teams; a line without owners leaves the path to the application, which has no team yet.
	file := "* @acme/platform\n/src/ mona@acme.example @acme/payments\n/vendor/\n"
	ok(maintainer, "PUT", base+"/codeowners", map[string]any{"content": file})
	want("from the file", "a=payments/codeowners b=platform/codeowners c=/")
	if a := findingByRule(t, h, "rule.a"); a.Owner != "mona@acme.example" {
		t.Fatalf("the person of the same line is still the owner: %q", a.Owner)
	}

	// The team of the application has what the file leaves. Only a maintainer chooses it.
	for name, token := range map[string]string{"viewer": viewer, "triager": triager} {
		if code, _, raw := patch(token, map[string]any{"assigned_team": "x"}); code != http.StatusForbidden {
			t.Fatalf("a %s changed it: %d %s", name, code, raw)
		}
	}
	code, res, raw := patch(maintainer, map[string]any{"assigned_team": "  Core Services "})
	if code != http.StatusOK || res.AssignedTeam != "Core Services" || !res.FromCodeowners || res.UpdatedBy != "user:lead@acme.example" || res.Applied == nil || res.Applied.Changed != 1 {
		t.Fatalf("choose the team: %d %s", code, raw)
	}
	want("the application's team has the rest", "a=payments/codeowners b=platform/codeowners c=Core Services/application")

	// A person gives one finding to a team, and takes another away from every team. Both stay whatever happens later.
	b := findingByRule(t, h, "rule.b")
	ok(triager, "PATCH", "/api/v1/findings/"+b.ID.String(), map[string]any{"team": "docs"})
	want("one by hand", "a=payments/codeowners b=docs/manual c=Core Services/application")
	events, err := h.store.GetFindingEvents(ctx, h.tenant, b.ID)
	if err != nil || !slices.ContainsFunc(events, func(e *domain.FindingEvent) bool {
		return e.Type == "team_changed" && e.Actor == "user:sara@acme.example"
	}) {
		t.Fatalf("the timeline does not say who gave it away: %v %v", events, err)
	}

	// Off: the file assigns neither a team nor an owner, and its list is still there to read.
	code, res, raw = patch(maintainer, map[string]any{"from_codeowners": false})
	if code != http.StatusOK || res.FromCodeowners || res.AssignedTeam != "Core Services" {
		t.Fatalf("turn the file off: %d %s", code, raw)
	}
	want("off", "a=Core Services/application b=docs/manual c=Core Services/application")
	a := findingByRule(t, h, "rule.a")
	if a.Owner != "" || a.OwnerSource != "" || !slices.Equal(a.Codeowners, []string{"mona@acme.example", "@acme/payments"}) {
		t.Fatalf("off: owner %q %q, code owners %v", a.Owner, a.OwnerSource, a.Codeowners)
	}
	// It stays off for a new file and for a new scan.
	ok(maintainer, "PUT", base+"/codeowners", map[string]any{"content": file + "/src/api/ @acme/api\n"})
	h.waitRun(h.uploadAndComplete(semgrepReport(
		semgrepResult("rule.a", "src/api/a.go", 3),
		semgrepResult("rule.b", "docs/b.md", 4),
		semgrepResult("rule.c", "vendor/lib/c.go", 5),
		semgrepResult("rule.d", "src/new.go", 7),
	), uctx))
	want("off, after a file and a scan", "a=Core Services/application b=docs/manual c=Core Services/application")
	if d := findingByRule(t, h, "rule.d"); d.Team != "Core Services" || d.TeamSource != "application" {
		t.Fatalf("a new finding while it is off: %q %q", d.Team, d.TeamSource)
	}
	// Applying again writes nothing.
	v := findingByRule(t, h, "rule.a").Version
	if _, res, raw := patch(maintainer, map[string]any{"from_codeowners": false}); res.Applied == nil || res.Applied.Changed != 0 {
		t.Fatalf("the same again: %s", raw)
	}
	if got := findingByRule(t, h, "rule.a").Version; got != v {
		t.Fatalf("an unchanged finding was written: version %d -> %d", v, got)
	}

	// On again: the newest file assigns.
	if code, _, raw := patch(maintainer, map[string]any{"from_codeowners": true}); code != http.StatusOK {
		t.Fatalf("on again: %d %s", code, raw)
	}
	want("on again", "a=api/codeowners b=docs/manual c=Core Services/application")

	// No team, by hand, is a choice too.
	ok(triager, "PATCH", "/api/v1/findings/"+a.ID.String(), map[string]any{"team": ""})
	ok(maintainer, "PUT", base+"/codeowners", map[string]any{"content": file})
	want("nobody by hand", "a=/manual b=docs/manual c=Core Services/application")

	// The filter: any case, and none.
	for q, n := range map[string]int{`team:DOCS`: 1, `team:"core services"`: 1, `team:none`: 1, `team:docs,payments`: 2, `-team:none`: 3, `team:nobody`: 0} {
		if got := h.page(q, ""); len(got) != n {
			t.Errorf("%s: %d findings, want %d", q, len(got), n)
		}
	}
	// The names in use, with their open findings.
	var list query.TeamsResponse
	_ = json.Unmarshal(ok(viewer, "GET", "/api/v1/teams", nil), &list)
	got := map[string]int{}
	for _, x := range list.Teams {
		got[x.Name] = x.Open
	}
	if len(got) != 3 || got["docs"] != 1 || got["Core Services"] != 1 || got["payments"] != 1 {
		t.Fatalf("teams: %v", got)
	}

	// Another tenant sees and changes nothing.
	other := uuid.New()
	if _, err := h.store.GetApplicationOwnership(ctx, other, app); err == nil {
		t.Fatal("another tenant read it")
	}
	if x, err := h.store.Teams(ctx, other); err != nil || len(x) != 0 {
		t.Fatalf("another tenant's teams: %v %v", x, err)
	}
	if r, err := h.store.ApplyApplicationCodeowners(ctx, other, app); err != nil || r.Changed != 0 {
		t.Fatalf("another tenant applied it: %+v %v", r, err)
	}

	for name, body := range map[string]any{
		"nothing":           map[string]any{},
		"an unknown field":  map[string]any{"team": "x"},
		"not a boolean":     map[string]any{"from_codeowners": "no"},
		"two lines":         map[string]any{"assigned_team": "a\nb"},
		"more than 128":     map[string]any{"assigned_team": strings.Repeat("t", 129)},
		"a NUL in the name": map[string]any{"assigned_team": "a\x00b"},
	} {
		if code, _, raw := patch(maintainer, body); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, code, raw)
		}
	}
	if code, raw := h.callAs(triager, "PATCH", "/api/v1/findings/"+a.ID.String(), map[string]any{"team": strings.Repeat("t", 129)}, nil); code != http.StatusBadRequest {
		t.Errorf("a long team on a finding: %d %s", code, raw)
	}
	if code, _ := h.callAs(maintainer, "PATCH", "/api/v1/applications/"+uuid.NewString()+"/ownership", map[string]any{"from_codeowners": false}, nil); code != http.StatusNotFound {
		t.Errorf("no such application: %d", code)
	}
}

// The findings follow the team of the application, whoever states it: a person, the resource, or Backstage (D264).
func TestTeamOwnership_TheApplicationsTeam(t *testing.T) {
	ctx := context.Background()
	h := newUploadHarness(t)
	h.formatHint = "semgrep"
	h.waitRun(h.uploadAndComplete(semgrepReport(semgrepResult("rule.a", "src/a.go", 3)), domain.UploadContext{Repository: "github.com/acme/shop", Branch: "main"}))
	id := findingByRule(t, h, "rule.a").ApplicationID
	app, err := h.store.GetApplication(ctx, h.tenant, id)
	if err != nil {
		t.Fatal(err)
	}
	maintainer := h.tokenFor(auth.RoleMaintainer, "lead@acme.example")
	base := "/api/v1/applications/" + id.String()
	want := func(what, finding, shown, source string) {
		t.Helper()
		if f := findingByRule(t, h, "rule.a"); f.Team != finding {
			t.Fatalf("%s: the finding has %q, want %q", what, f.Team, finding)
		}
		_, raw := h.callAs(maintainer, "GET", base+"/catalog-info", nil, nil)
		var c query.CatalogInfoResponse
		_ = json.Unmarshal(raw, &c)
		if c.Team != shown || c.TeamSource != source {
			t.Fatalf("%s: shown %q from %q, want %q from %q", what, c.Team, c.TeamSource, shown, source)
		}
		cov, err := h.store.ListCoverageApplications(ctx, h.tenant)
		if err != nil || len(cov) != 1 || cov[0].Team != shown || cov[0].TeamSource != source {
			t.Fatalf("%s: coverage says %+v %v", what, cov, err)
		}
	}
	catalog := func(owner string) {
		t.Helper()
		content := "apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata:\n  name: shop\nspec:\n  type: service\n  lifecycle: production\n  owner: " + owner + "\n"
		if code, raw := h.callAs(maintainer, "PUT", base+"/catalog-info", map[string]any{"content": content}, nil); code != http.StatusOK {
			t.Fatalf("catalog-info: %d %s", code, raw)
		}
	}
	resource := func(team string) {
		t.Helper()
		x := *app
		x.Team = team
		if err := h.store.SaveApplication(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	catalog("group:default/web")
	want("Backstage", "web", "group:default/web", "backstage")
	resource("billing")
	want("the resource", "billing", "billing", "resource")
	if code, raw := h.callAs(maintainer, "PATCH", base+"/ownership", map[string]any{"assigned_team": "core"}, nil); code != http.StatusOK {
		t.Fatalf("%d %s", code, raw)
	}
	want("a person", "core", "core", "manual")
	resource("other")
	want("the resource does not undo a person", "core", "core", "manual")
	if code, raw := h.callAs(maintainer, "PATCH", base+"/ownership", map[string]any{"assigned_team": ""}, nil); code != http.StatusOK {
		t.Fatalf("%d %s", code, raw)
	}
	want("given back", "other", "other", "resource")
	resource("")
	catalog("user:default/jane")
	want("a Backstage user is no team", "", "user:default/jane", "backstage")
}

// A person who gives a finding to a team while the file is being applied is not written over (D264).
func TestTeamOwnership_APersonChangesItMeanwhile(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	h := newUploadHarness(t)
	h.formatHint = "semgrep"
	h.waitRun(h.uploadAndComplete(semgrepReport(semgrepResult("rule.a", "src/a.go", 3), semgrepResult("rule.b", "src/b.go", 3)),
		domain.UploadContext{Repository: "github.com/acme/shop", Branch: "main"}))
	a := findingByRule(t, h, "rule.a")
	if err := h.store.SaveApplicationCodeowners(ctx, h.tenant, a.ApplicationID, "* @acme/payments\n", "ci"); err != nil {
		t.Fatal(err)
	}
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `UPDATE finding SET team = 'docs', team_source = 'manual', version = version + 1 WHERE id = $1`, a.ID); err != nil {
		t.Fatal(err)
	}
	type result struct {
		res store.CodeownersApplied
		err error
	}
	done := make(chan result, 1)
	go func() {
		res, err := h.store.ApplyApplicationCodeowners(ctx, h.tenant, a.ApplicationID)
		done <- result{res, err}
	}()
	for blocked := false; !blocked; { // it has read the old row, and waits for ours
		if err := h.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND locktype = 'transactionid')`).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil || r.res.Changed != 2 { // b, and the code owners of a when it is read again
		t.Fatalf("applied: %+v %v", r.res, r.err)
	}
	if a = findingByRule(t, h, "rule.a"); a.Team != "docs" || a.TeamSource != "manual" || !slices.Equal(a.Codeowners, []string{"@acme/payments"}) {
		t.Fatalf("the person's team was written over: %q %q %v", a.Team, a.TeamSource, a.Codeowners)
	}
	if b := findingByRule(t, h, "rule.b"); b.Team != "payments" {
		t.Fatalf("the other finding: %q", b.Team)
	}
}
