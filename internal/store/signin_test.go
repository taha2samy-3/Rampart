package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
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

// login is `rampart login` of somebody who is signed in to a browser.
func (b browser) login() string {
	b.e.t.Helper()
	m := auth.NewDeviceAuthManager(b.e.h.store)
	code, err := m.CreateDeviceCode("rampart-cli", "", b.e.site.URL)
	if err != nil {
		b.e.t.Fatal(err)
	}
	role, _, err := b.e.h.store.GetMemberRole(context.Background(), b.e.h.tenant, b.id)
	if err != nil {
		b.e.t.Fatal(err)
	}
	var email string
	if err := b.e.h.pool.QueryRow(context.Background(), `SELECT email FROM app_user WHERE id = $1`, b.id).Scan(&email); err != nil {
		b.e.t.Fatal(err)
	}
	if err := m.VerifyUserCode(context.Background(), code.UserCode, &auth.ContextUser{TenantID: b.e.h.tenant, UserID: b.id, Email: email, Role: role}); err != nil {
		b.e.t.Fatal(err)
	}
	res, err := m.PollToken(code.DeviceCode, "rampart-cli")
	if err != nil {
		b.e.t.Fatal(err)
	}
	return res.AccessToken
}

// rest calls the API as a browser, or with a token.
func (e *mcpEnv) rest(who any, method, path string, out any) (int, string) {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.site.URL+"/api/v1"+path, nil)
	switch w := who.(type) {
	case browser:
		req.AddCookie(w.cookie)
		req.Header.Set("X-CSRF-Token", w.csrf)
	case string:
		req.Header.Set("Authorization", "Bearer "+w)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, _ := io.ReadAll(res.Body)
	if out != nil && res.StatusCode == http.StatusOK {
		if err := json.Unmarshal(raw, out); err != nil {
			e.t.Fatal(err)
		}
	}
	return res.StatusCode, string(raw)
}

func (e *mcpEnv) sessions(who any) (query.SignInsResponse, string) {
	e.t.Helper()
	var l query.SignInsResponse
	if code, body := e.rest(who, "GET", "/sessions", &l); code != http.StatusOK {
		e.t.Fatalf("sessions: %d %s", code, body)
	}
	var out []string
	for _, s := range l.Items {
		out = append(out, s.Person)
	}
	slices.Sort(out)
	return l, strings.Join(out, " ")
}

func (e *mcpEnv) tokens(who any) (query.AccessTokensResponse, string) {
	e.t.Helper()
	var l query.AccessTokensResponse
	if code, body := e.rest(who, "GET", "/tokens", &l); code != http.StatusOK {
		e.t.Fatalf("tokens: %d %s", code, body)
	}
	var out []string
	for _, s := range l.Items {
		out = append(out, string(s.Kind)+":"+s.Name+":"+s.Role)
	}
	slices.Sort(out)
	return l, strings.Join(out, " ")
}

func (e *mcpEnv) otherTenant() uuid.UUID {
	e.t.Helper()
	id := uuid.New()
	if _, err := e.h.pool.Exec(context.Background(), `INSERT INTO tenant (id, slug, display_name) VALUES ($1, $2, 'Other')`, id, "o-"+id.String()[:8]); err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *mcpEnv) ended(what string) string {
	e.t.Helper()
	var who string
	if err := e.h.pool.QueryRow(context.Background(), `SELECT coalesce(string_agg((actor->>'id') || ' ended that of ' || (after->>'of'), ', ' ORDER BY at), '') FROM audit_event WHERE tenant_id = $1 AND action = $2`,
		e.h.tenant, what+".end").Scan(&who); err != nil {
		e.t.Fatal(err)
	}
	return who
}

func TestSessions_ListAndEnd_OnPostgreSQL(t *testing.T) {
	e := newMCPEnv(t)
	ctx := context.Background()
	ann, desk := e.browser("ann@acme.example", auth.RoleViewer, auth.IdPLink{ID: uuid.New(), Name: "okta", Subject: "s"}), e.browser("ann@acme.example", auth.RoleViewer, auth.IdPLink{})
	bob, root := e.browser("bob@acme.example", auth.RoleOwner, auth.IdPLink{}), e.browser("root@acme.example", auth.RoleAdmin, auth.IdPLink{})

	mine, who := e.sessions(ann)
	if who != "ann@acme.example ann@acme.example" || mine.Everyone || mine.Total != 2 {
		t.Fatalf("her own: %+v", mine)
	}
	i := slices.IndexFunc(mine.Items, func(s domain.SignIn) bool { return s.Current })
	if i < 0 || mine.Items[i].Provider != "okta" || mine.Items[1-i].Current || mine.Items[1-i].Provider != "" {
		t.Fatalf("the one that asks: %+v", mine.Items)
	}
	all, who := e.sessions(root)
	if who != "ann@acme.example ann@acme.example bob@acme.example root@acme.example" || !all.Everyone || all.Total != 4 {
		t.Fatalf("everybody's: %+v", all)
	}
	_, body := e.rest(root, "GET", "/sessions", nil)
	if hash := auth.HashToken(strings.SplitN(ann.cookie.Value, ".", 2)[1]); strings.Contains(body, hash) || strings.Contains(body, "hash") {
		t.Error("the list holds what opens a session")
	}
	of := func(email string) string {
		return "/sessions/" + all.Items[slices.IndexFunc(all.Items, func(s domain.SignIn) bool { return s.Person == email })].ID.String()
	}
	if code, _ := e.rest(ann, "DELETE", of("bob@acme.example"), nil); code != http.StatusNotFound {
		t.Errorf("she ends his: %d", code)
	}
	if code, _ := e.rest(bob, "DELETE", of("root@acme.example"), nil); code != http.StatusNotFound {
		t.Errorf("an owner ends an administrator's: %d", code)
	}
	noCSRF := ann
	noCSRF.csrf = ""
	if code, _ := e.rest(noCSRF, "DELETE", "/sessions/"+mine.Items[1-i].ID.String(), nil); code != http.StatusForbidden {
		t.Errorf("without the token of the page: %d", code)
	}
	for _, id := range []string{"nonsense", uuid.NewString()} {
		if code, _ := e.rest(root, "DELETE", "/sessions/"+id, nil); code != http.StatusNotFound {
			t.Errorf("%s: %d", id, code)
		}
	}
	stranger := e.otherTenant()
	if _, err := e.h.store.EndSignIn(ctx, stranger, mine.Items[0].ID, nil); err == nil {
		t.Error("another tenant ended it")
	}
	if l, n, err := e.h.store.ListSignIns(ctx, stranger, nil, time.Hour); err != nil || n != 0 || len(l) != 0 {
		t.Errorf("another tenant sees %v %v", l, err)
	}
	if who := e.ended("session"); who != "" {
		t.Errorf("nothing ended yet: %s", who)
	}

	if code, _ := e.rest(ann, "DELETE", "/sessions/"+mine.Items[1-i].ID.String(), nil); code != http.StatusNoContent {
		t.Fatalf("her other one: %d", code)
	}
	if code, _ := e.rest(desk, "GET", "/sessions", nil); code != http.StatusUnauthorized {
		t.Errorf("it still opens: %d", code)
	}
	if code, _ := e.rest(root, "DELETE", of("bob@acme.example"), nil); code != http.StatusNoContent {
		t.Fatalf("an administrator ends his: %d", code)
	}
	if code, _ := e.rest(bob, "GET", "/sessions", nil); code != http.StatusUnauthorized {
		t.Errorf("his still opens: %d", code)
	}
	if who := e.ended("session"); who != "user:ann@acme.example ended that of ann@acme.example, user:root@acme.example ended that of bob@acme.example" {
		t.Errorf("the audit log: %s", who)
	}

	// Over, though the row is there: its time ran out, or nobody used it for longer than the server or the provider allows.
	for name, set := range map[string]string{
		"ran out":                    "expires_at = now() - interval '1 minute'",
		"idle":                       "last_seen_at = now() - interval '9 hours'",
		"idle for the provider":      "last_seen_at = now() - interval '2 hours', idle_timeout_seconds = 3600",
		"a provider that gives more": "last_seen_at = now() - interval '9 hours', idle_timeout_seconds = 360000",
	} {
		e.browser("carl@acme.example", auth.RoleViewer, auth.IdPLink{})
		if _, who := e.sessions(root); !strings.Contains(who, "carl") {
			t.Fatal("his is not in the list")
		}
		if _, err := e.h.pool.Exec(ctx, `UPDATE session SET `+set+` WHERE tenant_id = $1 AND user_id = (SELECT id FROM app_user WHERE email = 'carl@acme.example' AND issuer = 'https://sso.test')`, e.h.tenant); err != nil {
			t.Fatal(err)
		}
		if _, who := e.sessions(root); strings.Contains(who, "carl") {
			t.Errorf("%s: it is in the list", name)
		}
	}
}

func TestTokens_ListAndEnd_OnPostgreSQL(t *testing.T) {
	e := newMCPEnv(t)
	ctx := context.Background()
	ann, bob, root := e.browser("ann@acme.example", auth.RoleMaintainer, auth.IdPLink{}), e.browser("bob@acme.example", auth.RoleViewer, auth.IdPLink{}), e.browser("root@acme.example", auth.RoleAdmin, auth.IdPLink{})
	annTok, bobTok := ann.login(), bob.login()
	source := uuid.New()
	if _, err := e.h.pool.Exec(ctx, `INSERT INTO scan_source (id, tenant_id, name, type, scanner_family) VALUES ($1, $2, 'nightly', 'upload', 'semgrep')`, source, e.h.tenant); err != nil {
		t.Fatal(err)
	}
	ci, rec, err := auth.GenerateToken(e.h.tenant, auth.RoleIngest, "github:acme/shop", []string{"ingest"}, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rec.ScanSourceID = &source
	if err := e.h.store.SaveToken(ctx, rec); err != nil {
		t.Fatal(err)
	}

	e.h.tokenFor(auth.RoleAdmin, "admin@rampart.local")

	mine, who := e.tokens(ann)
	if who != "person:ann@acme.example:maintainer" || mine.Everyone || mine.Items[0].Current || mine.Items[0].LastUsedAt != nil {
		t.Fatalf("her own: %+v", mine)
	}
	if d := time.Until(*mine.Items[0].ExpiresAt); d < 29*24*time.Hour || d > 30*24*time.Hour {
		t.Errorf("it ends in %s", d)
	}
	viaToken, who := e.tokens(annTok)
	if who != "person:ann@acme.example:maintainer" || !viaToken.Items[0].Current || viaToken.Items[0].LastUsedAt == nil {
		t.Errorf("with the token itself: %+v", viaToken)
	}
	all, who := e.tokens(root)
	if who != "person:ann@acme.example:maintainer person:bob@acme.example:viewer pipeline:github:acme/shop:ingest server:admin@rampart.local:admin" || !all.Everyone || all.Total != 4 {
		t.Fatalf("everybody's: %s", who)
	}
	if last := all.Items[3]; last.ScanSource != "nightly" {
		t.Errorf("the pipeline's comes last, with its source: %+v", last)
	}
	_, body := e.rest(root, "GET", "/tokens", nil)
	for _, secret := range []string{annTok, auth.HashToken(annTok), auth.HashToken(annTok)[:8]} {
		if strings.Contains(body, secret) {
			t.Error("the list holds a part of a token")
		}
	}
	of := func(name string) string {
		return "/tokens/" + all.Items[slices.IndexFunc(all.Items, func(s domain.AccessToken) bool { return s.Name == name })].ID.String()
	}
	for _, c := range []struct {
		who  any
		path string
		want int
	}{
		{ann, of("bob@acme.example"), 404}, {annTok, of("bob@acme.example"), 404}, {ann, of("github:acme/shop"), 404}, {ann, of("admin@rampart.local"), 404},
		{root, "/tokens/nonsense", 404}, {root, "/tokens/" + uuid.NewString(), 404}, {ci, of("bob@acme.example"), 403}, {ci, "/tokens/current", 403}, {ann, "/tokens/current", 400}, {"rpt_nonsense", "/tokens/current", 401},
	} {
		if code, body := e.rest(c.who, "DELETE", c.path, nil); code != c.want {
			t.Errorf("DELETE %s: %d %s, want %d", c.path, code, body, c.want)
		}
	}
	if code, _ := e.rest(ci, "GET", "/tokens", nil); code != http.StatusForbidden {
		t.Errorf("a pipeline reads the list: %d", code)
	}
	stranger := e.otherTenant()
	if _, err := e.h.store.EndAccessToken(ctx, stranger, mine.Items[0].ID, nil); err == nil {
		t.Error("another tenant ended it")
	}
	if l, n, err := e.h.store.ListAccessTokens(ctx, stranger, nil); err != nil || n != 0 || len(l) != 0 {
		t.Errorf("another tenant sees %v %v", l, err)
	}

	if code, _ := e.rest(root, "DELETE", of("bob@acme.example"), nil); code != http.StatusNoContent {
		t.Fatalf("an administrator ends his: %d", code)
	}
	if code, _ := e.rest(bobTok, "GET", "/tokens", nil); code != http.StatusUnauthorized {
		t.Errorf("it is still good: %d", code)
	}
	if code, _ := e.rest(root, "DELETE", of("bob@acme.example"), nil); code != http.StatusNotFound {
		t.Errorf("a second time: %d", code)
	}
	if code, body := e.rest(annTok, "DELETE", "/tokens/current", nil); code != http.StatusNoContent { // `rampart logout`
		t.Fatalf("its own: %d %s", code, body)
	}
	if code, _ := e.rest(annTok, "DELETE", "/tokens/current", nil); code != http.StatusUnauthorized {
		t.Errorf("it is still good: %d", code)
	}
	if code, _ := e.rest(root, "DELETE", of("github:acme/shop"), nil); code != http.StatusNoContent {
		t.Fatalf("a pipeline's: %d", code)
	}
	if _, err := e.h.store.LookupTokenByHash(ctx, e.h.tenant, auth.HashToken(ci)); err == nil {
		t.Error("the pipeline still gets in")
	}
	if _, who := e.tokens(root); who != "server:admin@rampart.local:admin" {
		t.Errorf("what is left: %s", who)
	}
	if who := e.ended("token"); who != "user:root@acme.example ended that of bob@acme.example, user:ann@acme.example ended that of ann@acme.example, user:root@acme.example ended that of github:acme/shop" {
		t.Errorf("the audit log: %s", who)
	}
}

// A person's token follows the person: it never does more than they may, and it ends with their membership.
func TestTokens_FollowThePerson_OnPostgreSQL(t *testing.T) {
	e := newMCPEnv(t)
	ctx := context.Background()
	ann := e.browser("ann@acme.example", auth.RoleMaintainer, auth.IdPLink{})
	tok := ann.login()
	role := func() string {
		t.Helper()
		rec, err := e.h.store.LookupTokenByHash(ctx, e.h.tenant, auth.HashToken(tok))
		if err != nil {
			return err.Error()
		}
		return string(rec.Role)
	}
	member := func(r auth.Role) {
		t.Helper()
		if err := e.h.store.UpsertMember(ctx, e.h.tenant, ann.id, r); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct{ held, want auth.Role }{{auth.RoleViewer, auth.RoleViewer}, {auth.RoleMaintainer, auth.RoleMaintainer}, {auth.RoleAdmin, auth.RoleMaintainer}} {
		member(c.held)
		if got := role(); got != string(c.want) {
			t.Errorf("a maintainer's token when they are %s: %s, want %s", c.held, got, c.want)
		}
		if _, who := e.tokens(ann); !strings.Contains(who, "person:ann@acme.example:"+string(c.want)) {
			t.Errorf("the list says %s, want %s", who, c.want)
		}
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.h.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	root := e.browser("root@acme.example", auth.RoleAdmin, auth.IdPLink{})
	gone := func(what string) {
		t.Helper()
		if got := role(); got != auth.ErrUnauthorized.Error() {
			t.Errorf("%s: %s", what, got)
		}
		if _, who := e.tokens(root); strings.Contains(who, "ann@") {
			t.Errorf("%s: the list has it", what)
		}
	}
	exec(`UPDATE app_user SET status = 'disabled' WHERE id = $1`, ann.id)
	gone("switched off")
	exec(`UPDATE app_user SET status = 'active' WHERE id = $1`, ann.id)
	exec(`DELETE FROM tenant_member WHERE tenant_id = $1 AND user_id = $2`, e.h.tenant, ann.id)
	gone("no longer a member")

	// The local administrator changes the password: what was opened with the old one is over.
	member(auth.RoleMaintainer)
	exec(`INSERT INTO local_admin (id, tenant_id, username, password_hash, user_id) VALUES ($1, $2, 'root', 'x', $3)`, uuid.New(), e.h.tenant, ann.id)
	if got := role(); got != "maintainer" {
		t.Fatalf("before it: %s", got)
	}
	if err := e.h.store.SetLocalAdminPassword(ctx, e.h.tenant, "root", "y"); err != nil {
		t.Fatal(err)
	}
	gone("a new password")
}

func TestTokens_LastUse_OnPostgreSQL(t *testing.T) {
	e := newMCPEnv(t)
	ctx := context.Background()
	tok := e.browser("ann@acme.example", auth.RoleViewer, auth.IdPLink{}).login()
	hash := auth.HashToken(tok)
	at := func(set string) (at *time.Time) {
		t.Helper()
		if set != "" {
			if _, err := e.h.pool.Exec(ctx, `UPDATE api_token SET `+set+` WHERE hash = decode($1, 'hex')`, hash); err != nil {
				t.Fatal(err)
			}
		}
		_, _ = e.h.store.LookupTokenByHash(ctx, e.h.tenant, hash)
		if err := e.h.pool.QueryRow(ctx, `SELECT last_used_at FROM api_token WHERE hash = decode($1, 'hex')`, hash).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	first := at("")
	if first == nil || time.Since(*first) > time.Minute {
		t.Fatalf("the first use: %v", first)
	}
	if again := at(""); !again.Equal(*first) {
		t.Error("a second use within five minutes writes again")
	}
	if old := at("last_used_at = now() - interval '4 minutes'"); time.Since(*old) < 3*time.Minute {
		t.Error("after four minutes it writes")
	}
	if later := at("last_used_at = now() - interval '6 minutes'"); time.Since(*later) > time.Minute {
		t.Error("after six minutes it does not write")
	}
	if over := at("last_used_at = NULL, expires_at = now() - interval '1 minute'"); over != nil {
		t.Error("a refused token counts as used")
	}
}

// What ran out goes, and the last sign-in of each person stays: the People page and SCIM read the provider and the groups from it.
func TestSessionsAndTokens_Housekeeping(t *testing.T) {
	e := newMCPEnv(t)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.h.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 3 {
		e.browser("ann@acme.example", auth.RoleViewer, auth.IdPLink{ID: uuid.New(), Name: fmt.Sprintf("p%d", i), Subject: "s"})
	}
	e.browser("bob@acme.example", auth.RoleViewer, auth.IdPLink{})
	exec(`UPDATE session SET expires_at = now() - interval '1 minute' WHERE tenant_id = $1 AND user_id IN (SELECT id FROM app_user WHERE email = 'ann@acme.example')`, e.h.tenant)
	for name, set := range map[string]string{
		"good": "name = name", "for ever": "expires_at = NULL", "just over": "expires_at = now() - interval '1 hour'", "just ended": "revoked_at = now()",
		"long over": "expires_at = now() - interval '2 days'", "long ended": "revoked_at = now() - interval '2 days'",
	} {
		e.h.tokenFor(auth.RoleViewer, name)
		exec(`UPDATE api_token SET `+set+` WHERE tenant_id = $1 AND name = $2`, e.h.tenant, name)
	}
	if _, err := store.Housekeeping(ctx, e.h.sys.Pool(), time.Now()); err != nil {
		t.Fatal(err)
	}
	var left string
	if err := e.h.pool.QueryRow(ctx, `SELECT string_agg(coalesce(idp_name, '-'), ' ' ORDER BY created_at) FROM session WHERE tenant_id = $1`, e.h.tenant).Scan(&left); err != nil || left != "p2 -" {
		t.Errorf("the sessions that are left: %q %v", left, err)
	}
	if err := e.h.pool.QueryRow(ctx, `SELECT string_agg(name, ', ' ORDER BY name) FROM api_token WHERE tenant_id = $1 AND name <> 'admin@rampart.local'`, e.h.tenant).Scan(&left); err != nil || left != "for ever, good, just ended, just over" {
		t.Errorf("the tokens that are left: %q %v", left, err)
	}
}
