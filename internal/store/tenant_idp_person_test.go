package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"rampart/internal/auth"
	"rampart/internal/domain"
)

// TestTenantProviderPerson_OnPostgreSQL: a person of a tenant's own identity provider is that tenant's only, whatever
// issuer the provider claims; the role held here before D212 comes along once, and no other (D212).
func TestTenantProviderPerson_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	app, sys := setupStores(t, ctx)
	owner, err := pgxpool.New(ctx, sharedDirectURL)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	var tenants [2]uuid.UUID
	for i := range tenants {
		tn := &domain.Tenant{ID: uuid.New(), Slug: "idp-" + uuid.NewString()[:8], DisplayName: "idp", CreatedAt: time.Now().UTC()}
		if err := sys.CreateTenant(ctx, tn); err != nil {
			t.Fatal(err)
		}
		tenants[i] = tn.ID
	}
	here, elsewhere := tenants[0], tenants[1]
	upsert := func(u auth.User) uuid.UUID {
		t.Helper()
		id, err := app.UpsertUser(ctx, u)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	role := func(tenant, user uuid.UUID) auth.Role {
		t.Helper()
		r, _, err := app.GetMemberRole(ctx, tenant, user)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	sub := uuid.NewString()
	real := upsert(auth.User{Issuer: "https://idp.test", Subject: sub, Email: "mona@acme.example"})
	for tenant, r := range map[uuid.UUID]auth.Role{here: auth.RoleOwner, elsewhere: auth.RoleAdmin} {
		if err := app.UpsertMember(ctx, tenant, real, r); err != nil {
			t.Fatal(err)
		}
	}

	mine := auth.User{Issuer: "https://idp.test", Subject: sub, Email: "boss@acme.example", Tenant: here}
	got := upsert(mine)
	if got == real {
		t.Fatal("a tenant's provider reached the person of another provider")
	}
	if r := role(here, got); r != auth.RoleOwner {
		t.Errorf("the role here is %q, want owner", r)
	}
	if r := role(elsewhere, got); r != "" {
		t.Errorf("the role elsewhere came along: %q", r)
	}
	if list, err := app.ListUserTenants(ctx, got); err != nil || len(list) != 1 || list[0].ID != here {
		t.Errorf("tenants of the person: %+v %v", list, err)
	}
	var email string
	if err := owner.QueryRow(ctx, `SELECT email FROM app_user WHERE id = $1`, real).Scan(&email); err != nil || email != "mona@acme.example" {
		t.Errorf("the other person's address: %q %v", email, err)
	}

	// The role is carried once: a membership removed afterwards stays removed.
	if _, err := owner.Exec(ctx, `DELETE FROM tenant_member WHERE user_id = $1`, got); err != nil {
		t.Fatal(err)
	}
	if again := upsert(mine); again != got || role(here, got) != "" {
		t.Errorf("second sign-in: person %v (want %v), role %q (want none)", again, got, role(here, got))
	}
	// The local administrator's row is under a fixed issuer that a SAML provider could claim.
	admin := upsert(auth.User{Issuer: auth.LocalIssuer, Subject: sub})
	if err := app.UpsertMember(ctx, here, admin, auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if fake := upsert(auth.User{Issuer: auth.LocalIssuer, Subject: sub, Tenant: here}); fake == admin || role(here, fake) != "" {
		t.Errorf("a tenant's provider took the local administrator's place (role %q)", role(here, fake))
	}
}
