package store_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/query"
)

// CODEOWNERS (B4, D186): CI sends the file; Rampart stores it, gives each finding the owners of its path (last match
// wins, a line with no owners un-owns), and makes the first owner who is a member of the tenant the finding's owner. A
// person's choice is never replaced. A new scan applies it to its findings; removing the file takes back what it gave.
func TestCodeowners(t *testing.T) {
	ctx := context.Background()
	h := newUploadHarness(t)
	h.formatHint = "semgrep"
	uctx := domain.UploadContext{Repository: "github.com/acme/shop", Branch: "main"}
	h.waitRun(h.uploadAndComplete(semgrepReport(
		semgrepResult("rule.a", "src/api/a.go", 3),
		semgrepResult("rule.b", "docs/b.md", 4),
		semgrepResult("rule.c", "vendor/lib/c.go", 5),
		semgrepResult("rule.e", "docs/deep/e.md", 6),
	), uctx))
	uid, err := h.sys.UpsertUser(ctx, auth.User{Issuer: "https://idp.example", Subject: "mona-1", Email: "Mona@Acme.example"})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.sys.UpsertMember(ctx, h.tenant, uid, auth.RoleTriager); err != nil {
		t.Fatal(err)
	}
	a := findingByRule(t, h, "rule.a")
	if len(a.Codeowners) != 0 || a.Owner != "" || a.OwnerSource != "" {
		t.Fatalf("before any file: %+v %q %q", a.Codeowners, a.Owner, a.OwnerSource)
	}
	path := "/api/v1/applications/" + a.ApplicationID.String() + "/codeowners"
	ci := h.tokenFor(auth.RoleMaintainer, "ci@acme.example")
	viewer := h.tokenFor(auth.RoleViewer, "vic@acme.example")
	triager := h.tokenFor(auth.RoleTriager, "sara@acme.example")

	put := func(token string, body any) (int, query.CodeownersResponse, []byte) {
		t.Helper()
		code, raw := h.callAs(token, "PUT", path, body, nil)
		var out query.CodeownersResponse
		_ = json.Unmarshal(raw, &out)
		return code, out, raw
	}

	// No file yet: GET answers with an empty one, not 404.
	code, raw := h.callAs(viewer, "GET", path, nil, nil)
	var got query.CodeownersResponse
	_ = json.Unmarshal(raw, &got)
	if code != http.StatusOK || got.Content != "" || len(got.Rules) != 0 || got.InvalidLines == nil {
		t.Fatalf("GET with no file: %d %s", code, raw)
	}

	file := strings.Join([]string{
		"# Owners of the shop",
		"*                 @acme/all",
		"/src/             mona@acme.example @acme/backend   # the backend",
		"docs/*            @acme/docs",
		"/vendor/",
		"[abc].go          @acme/nobody",
	}, "\n")

	// Who may send it: a viewer and a triager may not; a maintainer may.
	if code, _, raw := put(viewer, map[string]any{"content": file}); code != http.StatusForbidden {
		t.Fatalf("a viewer sent the file: %d %s", code, raw)
	}
	if code, _, raw := put(triager, map[string]any{"content": file}); code != http.StatusForbidden {
		t.Fatalf("a triager sent the file: %d %s", code, raw)
	}
	code, res, raw := put(ci, map[string]any{"content": file})
	if code != http.StatusOK {
		t.Fatalf("PUT: %d %s", code, raw)
	}
	if !slices.Equal(res.InvalidLines, []int{6}) || len(res.Rules) != 4 || res.Rules[3].Line != 5 || len(res.Rules[3].Owners) != 0 {
		t.Fatalf("the file as read: %s", raw)
	}
	if res.UpdatedBy != "user:ci@acme.example" || res.UpdatedAt == nil {
		t.Fatalf("who sent it: %s", raw)
	}
	// a, b and e change; c is un-owned by /vendor/ and had nothing: unchanged.
	if res.Applied == nil || res.Applied.Findings != 4 || res.Applied.Changed != 3 {
		t.Fatalf("applied: %s", raw)
	}

	a = findingByRule(t, h, "rule.a")
	if !slices.Equal(a.Codeowners, []string{"mona@acme.example", "@acme/backend"}) || a.Owner != "mona@acme.example" || a.OwnerSource != "codeowners" {
		t.Fatalf("a (last match wins, a member owns): %v %q %q", a.Codeowners, a.Owner, a.OwnerSource)
	}
	b := findingByRule(t, h, "rule.b")
	if !slices.Equal(b.Codeowners, []string{"@acme/docs"}) || b.Owner != "" || b.OwnerSource != "" {
		t.Fatalf("b (a team, no member to assign): %v %q %q", b.Codeowners, b.Owner, b.OwnerSource)
	}
	if c := findingByRule(t, h, "rule.c"); len(c.Codeowners) != 0 || c.Owner != "" {
		t.Fatalf("c (un-owned by a line with no owners): %v %q", c.Codeowners, c.Owner)
	}
	// docs/* is docs' direct children only: docs/deep/e.md falls back to *.
	if e := findingByRule(t, h, "rule.e"); !slices.Equal(e.Codeowners, []string{"@acme/all"}) {
		t.Fatalf("e (docs/* is not recursive): %v", e.Codeowners)
	}

	// The same file again changes nothing, and bumps no version.
	before := findingByRule(t, h, "rule.a").Version
	if code, res, raw := put(ci, map[string]any{"content": file}); code != http.StatusOK || res.Applied.Changed != 0 {
		t.Fatalf("the same file again: %d %s", code, raw)
	}
	if v := findingByRule(t, h, "rule.a").Version; v != before {
		t.Fatalf("an unchanged finding was written: version %d -> %d", before, v)
	}

	// Anyone may read it.
	code, raw = h.callAs(viewer, "GET", path, nil, nil)
	got = query.CodeownersResponse{}
	_ = json.Unmarshal(raw, &got)
	if code != http.StatusOK || got.Content != file || got.UpdatedBy != "user:ci@acme.example" || len(got.Rules) != 4 || got.Applied != nil {
		t.Fatalf("GET: %d %s", code, raw)
	}

	// A person's choice stays: b is assigned by hand, then the file names a member for docs; b keeps the person's owner.
	if code, raw := h.callAs(triager, "PATCH", "/api/v1/findings/"+b.ID.String(), map[string]any{"owner": "mona@acme.example"}, nil); code != http.StatusOK {
		t.Fatalf("assign b: %d %s", code, raw)
	}
	if b = findingByRule(t, h, "rule.b"); b.OwnerSource != "manual" {
		t.Fatalf("a hand-set owner: source %q", b.OwnerSource)
	}
	// And clearing by hand is a choice too: a is cleared, and the file does not give it back.
	if code, raw := h.callAs(triager, "PATCH", "/api/v1/findings/"+a.ID.String(), map[string]any{"owner": ""}, nil); code != http.StatusOK {
		t.Fatalf("clear a: %d %s", code, raw)
	}
	file2 := file + "\n/src/api/ @acme/api"
	if code, _, raw := put(ci, map[string]any{"content": file2}); code != http.StatusOK {
		t.Fatalf("PUT 2: %d %s", code, raw)
	}
	a = findingByRule(t, h, "rule.a")
	if !slices.Equal(a.Codeowners, []string{"@acme/api"}) || a.Owner != "" || a.OwnerSource != "manual" {
		t.Fatalf("a after a hand clear: %v %q %q", a.Codeowners, a.Owner, a.OwnerSource)
	}
	if b = findingByRule(t, h, "rule.b"); b.Owner != "mona@acme.example" || b.OwnerSource != "manual" {
		t.Fatalf("b after a hand assignment: %q %q", b.Owner, b.OwnerSource)
	}

	// A new scan: its new finding has its owners as soon as the run ends, without another PUT.
	h.waitRun(h.uploadAndComplete(semgrepReport(
		semgrepResult("rule.a", "src/api/a.go", 3),
		semgrepResult("rule.b", "docs/b.md", 4),
		semgrepResult("rule.c", "vendor/lib/c.go", 5),
		semgrepResult("rule.e", "docs/deep/e.md", 6),
		semgrepResult("rule.d", "src/new.go", 7),
	), uctx))
	d := findingByRule(t, h, "rule.d")
	if !slices.Equal(d.Codeowners, []string{"mona@acme.example", "@acme/backend"}) || d.Owner != "mona@acme.example" || d.OwnerSource != "codeowners" {
		t.Fatalf("a new finding after a scan: %v %q %q", d.Codeowners, d.Owner, d.OwnerSource)
	}
	// The owner filter finds it.
	code, raw = h.callAs(triager, "GET", "/api/v1/findings?q=owner:mona@acme.example", nil, nil)
	var list struct{ Items []domain.Finding }
	_ = json.Unmarshal(raw, &list)
	if code != http.StatusOK || len(list.Items) != 2 {
		t.Fatalf("owner:mona after CODEOWNERS (d, and b by hand): %d %s", code, raw)
	}

	// Removing the file takes back what it gave, and only that: d loses its owner, b keeps the hand-set one.
	code, res, raw = put(ci, map[string]any{"content": ""})
	if code != http.StatusOK || res.Content != "" || res.UpdatedAt != nil || len(res.Rules) != 0 {
		t.Fatalf("remove: %d %s", code, raw)
	}
	if d = findingByRule(t, h, "rule.d"); len(d.Codeowners) != 0 || d.Owner != "" || d.OwnerSource != "" {
		t.Fatalf("d after removal: %v %q %q", d.Codeowners, d.Owner, d.OwnerSource)
	}
	if b = findingByRule(t, h, "rule.b"); len(b.Codeowners) != 0 || b.Owner != "mona@acme.example" || b.OwnerSource != "manual" {
		t.Fatalf("b after removal: %v %q %q", b.Codeowners, b.Owner, b.OwnerSource)
	}
	code, raw = h.callAs(viewer, "GET", path, nil, nil)
	got = query.CodeownersResponse{}
	_ = json.Unmarshal(raw, &got)
	if code != http.StatusOK || got.Content != "" || got.UpdatedAt != nil {
		t.Fatalf("GET after removal: %d %s", code, raw)
	}
}

// What PUT refuses, and that a refused PUT stores nothing.
func TestCodeownersRefusals(t *testing.T) {
	h := newUploadHarness(t)
	h.formatHint = "semgrep"
	h.waitRun(h.uploadAndComplete(semgrepReport(semgrepResult("rule.a", "src/a.go", 3)),
		domain.UploadContext{Repository: "github.com/acme/shop", Branch: "main"}))
	a := findingByRule(t, h, "rule.a")
	path := "/api/v1/applications/" + a.ApplicationID.String() + "/codeowners"
	ci := h.tokenFor(auth.RoleMaintainer, "ci@acme.example")

	cases := []struct {
		name string
		path string
		body any
		want int
	}{
		{"no content field", path, map[string]any{}, http.StatusBadRequest},
		{"an unknown field", path, map[string]any{"content": "* @a", "branch": "main"}, http.StatusBadRequest},
		{"content not a string", path, map[string]any{"content": 3}, http.StatusBadRequest},
		{"a NUL character", path, map[string]any{"content": "* @a\x00"}, http.StatusBadRequest},
		{"exactly 3 MB", path, map[string]any{"content": strings.Repeat("a", domain.MaxCodeownersBytes)}, http.StatusRequestEntityTooLarge},
		{"an application that does not exist", "/api/v1/applications/" + uuid.NewString() + "/codeowners", map[string]any{"content": "* @a"}, http.StatusNotFound},
		{"not an id", "/api/v1/applications/shop/codeowners", map[string]any{"content": "* @a"}, http.StatusNotFound},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if code, raw := h.callAs(ci, "PUT", c.path, c.body, nil); code != c.want {
				t.Fatalf("got %d, want %d: %s", code, c.want, raw)
			}
		})
	}
	code, raw := h.callAs(ci, "GET", path, nil, nil)
	var got query.CodeownersResponse
	_ = json.Unmarshal(raw, &got)
	if code != http.StatusOK || got.Content != "" {
		t.Fatalf("a refused PUT stored something: %d %s", code, raw)
	}
	if code, _ := h.callAs("", "GET", path, nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", code)
	}

	// Just under the limit is taken, as on GitHub.
	big := strings.Repeat("# padding\n", (domain.MaxCodeownersBytes-100)/10) + "* @acme/all\n"
	if code, raw := h.callAs(ci, "PUT", path, map[string]any{"content": big}, nil); code != http.StatusOK {
		t.Fatalf("a file under 3 MB: %d %.200s", code, raw)
	}
	if a = findingByRule(t, h, "rule.a"); !slices.Equal(a.Codeowners, []string{"@acme/all"}) {
		t.Fatalf("the large file was not applied: %v", a.Codeowners)
	}
}
