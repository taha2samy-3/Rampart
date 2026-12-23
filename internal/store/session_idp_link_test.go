package store_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
)

// TestSessionIdPLink_OnPostgreSQL: a session keeps the identity provider that made it, and the provider can end its
// sessions in every tenant, by person and by session id, and nobody else's (D199).
func TestSessionIdPLink_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appStore, sysStore := setupStores(t, ctx)

	now := time.Now().UTC()
	idpA, idpB := uuid.New(), uuid.New()
	var tenants [2]uuid.UUID
	for i := range tenants {
		tn := &domain.Tenant{ID: uuid.New(), Slug: "slo-" + uuid.NewString()[:8], DisplayName: "slo", CreatedAt: now}
		if err := sysStore.CreateTenant(ctx, tn); err != nil {
			t.Fatal(err)
		}
		tenants[i] = tn.ID
	}
	user, err := appStore.UpsertUser(ctx, auth.User{Issuer: "https://idp.test", Subject: uuid.NewString(), Email: "alice@example.com", Name: "Alice"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tid := range tenants {
		if err := appStore.UpsertMember(ctx, tid, user, auth.RoleViewer); err != nil {
			t.Fatal(err)
		}
	}
	mk := func(tenant uuid.UUID, link auth.IdPLink) auth.SessionRecord {
		t.Helper()
		r := auth.SessionRecord{ID: uuid.New(), TenantID: tenant, UserID: user, TokenHash: auth.HashToken(uuid.NewString()),
			ExpiresAt: now.Add(time.Hour), LastSeenAt: now, CreatedAt: now, IdP: link}
		if err := appStore.CreateSession(ctx, r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	alive := func(r auth.SessionRecord) bool {
		t.Helper()
		_, err := appStore.LookupSession(ctx, r.TenantID, r.TokenHash)
		if err != nil && !errors.Is(err, auth.ErrUnauthorized) {
			t.Fatal(err)
		}
		return err == nil
	}
	link := func(idp uuid.UUID, subject, session string) auth.IdPLink {
		return auth.IdPLink{ID: idp, Name: "corp", Subject: subject, Session: session, Token: []byte{0, 1, 0xff}}
	}

	s1 := mk(tenants[0], link(idpA, "alice", "s1"))
	s2 := mk(tenants[1], link(idpA, "alice", "s2"))
	bob := mk(tenants[0], link(idpA, "bob", "s3"))
	other := mk(tenants[0], link(idpB, "alice", "s1"))
	noSession := mk(tenants[0], link(idpA, "alice", ""))
	local := mk(tenants[0], auth.IdPLink{})

	p, err := appStore.LookupSession(ctx, tenants[0], s1.TokenHash)
	if err != nil {
		t.Fatal(err)
	}
	if g := p.Session.IdP; g.ID != idpA || g.Name != "corp" || g.Subject != "alice" || g.Session != "s1" || !bytes.Equal(g.Token, []byte{0, 1, 0xff}) {
		t.Errorf("the link came back as %+v", g)
	}
	if p, err = appStore.LookupSession(ctx, tenants[0], local.TokenHash); err != nil || p.Session.IdP.Federated() || len(p.Session.IdP.Token) != 0 {
		t.Errorf("a local session: %+v %v", p, err)
	}

	// The provider's idle timeout stays with the session (D227); without one it is zero.
	timed := auth.SessionRecord{ID: uuid.New(), TenantID: tenants[0], UserID: user, TokenHash: auth.HashToken(uuid.NewString()),
		ExpiresAt: now.Add(time.Hour), LastSeenAt: now, CreatedAt: now, Idle: 30 * time.Minute}
	if err := appStore.CreateSession(ctx, timed); err != nil {
		t.Fatal(err)
	}
	if q, err := appStore.LookupSession(ctx, tenants[0], timed.TokenHash); err != nil || q.Session.Idle != 30*time.Minute || p.Session.Idle != 0 {
		t.Errorf("idle timeouts: %+v %v; without one %s", q, err, p.Session.Idle)
	}

	for name, call := range map[string]func() (int64, error){
		"no provider":          func() (int64, error) { return sysStore.RevokeIdPSessions(ctx, uuid.Nil, "alice", nil) },
		"no person or session": func() (int64, error) { return sysStore.RevokeIdPSessions(ctx, idpA, "", nil) },
	} {
		if n, err := call(); err == nil || n != 0 {
			t.Errorf("%s: %d %v, want an error", name, n, err)
		}
	}

	if n, err := sysStore.RevokeIdPSessions(ctx, idpA, "bob", []string{"s1"}); err != nil || n != 0 || !alive(s1) {
		t.Errorf("another person's name with this session id: %d %v", n, err)
	}
	if n, err := sysStore.RevokeIdPSessions(ctx, idpA, "", []string{"s1", "unknown"}); err != nil || n != 1 || alive(s1) || !alive(other) {
		t.Errorf("by session id: %d %v, s1 alive %v, the other provider's s1 alive %v", n, err, alive(s1), alive(other))
	}
	// The rest of alice's sessions of this provider, in both tenants, with or without a session id.
	if n, err := sysStore.RevokeIdPSessions(ctx, idpA, "alice", nil); err != nil || n != 2 || alive(s2) || alive(noSession) {
		t.Errorf("by person: %d %v, s2 alive %v, without an id alive %v", n, err, alive(s2), alive(noSession))
	}
	if !alive(bob) || !alive(other) || !alive(local) {
		t.Errorf("sessions that were not named ended: bob %v, other provider %v, local %v", alive(bob), alive(other), alive(local))
	}

	// Why the server asks the system connection: row-level security hides the rows from the application role.
	if n, err := appStore.RevokeIdPSessions(ctx, idpA, "bob", nil); err == nil && n != 0 || !alive(bob) {
		t.Errorf("the application role ended sessions across tenants: %d %v", n, err)
	}
}
