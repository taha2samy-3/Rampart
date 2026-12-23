package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/store"
)

// B4, D193 on PostgreSQL: the Backstage owner is the team only while the Application resource names none; a later
// resource team wins and the owner comes back when the resource drops it; another tenant cannot read the entity; the
// entity goes with its application.
func TestCatalogEntityOwnership_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)
	newTenant := func() *domain.Tenant {
		tn := &domain.Tenant{ID: uuid.New(), Slug: "bs-" + uuid.NewString()[:8], DisplayName: "T", CreatedAt: time.Now().UTC()}
		if err := sys.CreateTenant(ctx, tn); err != nil {
			t.Fatal(err)
		}
		return tn
	}
	tn, other := newTenant(), newTenant()
	id := uuid.New()
	save := func(team string) {
		t.Helper()
		app, err := domain.ApplicationSpec{DisplayName: "Shop", Team: team}.ToApplication(id, tn.ID, "shop")
		if err != nil {
			t.Fatal(err)
		}
		if err := sys.SaveApplication(ctx, app); err != nil {
			t.Fatal(err)
		}
	}
	coverage := func() (string, string) {
		t.Helper()
		cov, err := appStore.ListCoverageApplications(ctx, tn.ID)
		if err != nil || len(cov) != 1 {
			t.Fatalf("coverage: %+v %v", cov, err)
		}
		return cov[0].Team, cov[0].TeamSource
	}
	save("")
	if team, src := coverage(); team != "" || src != "" {
		t.Fatalf("no team and no entity: %q %q", team, src)
	}

	file := "apiVersion: backstage.io/v1alpha1\nkind: Component\nmetadata: {name: shop}\nspec: {type: service, lifecycle: production, owner: payments, system: checkout}\n"
	es, err := domain.ParseCatalogInfo(file)
	if err != nil || len(es) != 1 {
		t.Fatal(es, err)
	}
	if err := appStore.SaveApplicationCatalogEntity(ctx, tn.ID, id, file, &es[0], "user:ci@acme.example"); err != nil {
		t.Fatal(err)
	}
	got, err := appStore.GetApplicationCatalogEntity(ctx, tn.ID, id)
	if err != nil || got == nil || got.Content != file || got.Entity.Ref != "component:default/shop" || got.Entity.Owner != "group:default/payments" ||
		got.Entity.System != "system:default/checkout" || got.Entity.Lifecycle != "production" || got.UpdatedBy != "user:ci@acme.example" {
		t.Fatalf("read back: %+v %v", got, err)
	}
	if team, src := coverage(); team != "group:default/payments" || src != "backstage" {
		t.Fatalf("the owner is the team: %q %q", team, src)
	}
	// the resource names a team: it wins, and the stored owner is untouched
	save("platform")
	if team, src := coverage(); team != "platform" || src != "resource" {
		t.Fatalf("the resource's team: %q %q", team, src)
	}
	if a, _ := appStore.GetApplication(ctx, tn.ID, id); a.Team != "platform" {
		t.Fatalf("the application's own team was changed: %+v", a)
	}
	// the resource drops it: the owner is shown again, and was never written into the application
	save("")
	if team, src := coverage(); team != "group:default/payments" || src != "backstage" {
		t.Fatalf("after the resource dropped its team: %q %q", team, src)
	}
	if a, _ := appStore.GetApplication(ctx, tn.ID, id); a.Team != "" {
		t.Fatalf("the owner leaked into application.team: %q", a.Team)
	}
	// replaced, not added
	es[0].Owner = "user:default/jane"
	if err := appStore.SaveApplicationCatalogEntity(ctx, tn.ID, id, file, &es[0], "user:ci@acme.example"); err != nil {
		t.Fatal(err)
	}
	if team, _ := coverage(); team != "user:default/jane" {
		t.Fatalf("replaced owner: %q", team)
	}
	// another tenant sees nothing
	if got, err := appStore.GetApplicationCatalogEntity(ctx, other.ID, id); err != nil || got != nil {
		t.Fatalf("another tenant read it: %+v %v", got, err)
	}
	if err := appStore.SaveApplicationCatalogEntity(ctx, other.ID, id, file, &es[0], "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("another tenant wrote an entity for an application it does not have: %v", err)
	}
	if err := appStore.SaveApplicationCodeowners(ctx, other.ID, id, "* @x\n", "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("another tenant wrote a CODEOWNERS file for an application it does not have: %v", err)
	}
	if err := appStore.SaveApplicationCatalogEntity(ctx, tn.ID, uuid.New(), file, &es[0], "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an entity for no application: %v", err)
	}
	// the database refuses what the parser never makes
	bad := es[0]
	bad.Owner = "system:default/core"
	if err := appStore.SaveApplicationCatalogEntity(ctx, tn.ID, id, file, &bad, "x"); err == nil {
		t.Fatal("an owner that is not a group or a user was stored")
	}
	// nil removes it
	if err := appStore.SaveApplicationCatalogEntity(ctx, tn.ID, id, "", nil, "x"); err != nil {
		t.Fatal(err)
	}
	if got, _ := appStore.GetApplicationCatalogEntity(ctx, tn.ID, id); got != nil {
		t.Fatalf("not removed: %+v", got)
	}
	if team, src := coverage(); team != "" || src != "" {
		t.Fatalf("after removal: %q %q", team, src)
	}
}
