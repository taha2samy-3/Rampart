package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

// The list and the page say what an application is, where it runs, and its latest release as its version. The row's
// edit counter was shown as the version before (D205).
func TestApplicationSummary_IdentityAndVersion_OnPostgreSQL(t *testing.T) {
	ctx := context.Background()
	app, sys := setupStores(t, ctx)
	tn := &domain.Tenant{ID: uuid.New(), Slug: "sum-" + uuid.NewString()[:8], DisplayName: "T", CreatedAt: time.Now().UTC()}
	if err := sys.CreateTenant(ctx, tn); err != nil {
		t.Fatal(err)
	}
	shop, err := domain.ApplicationSpec{Type: "repo", Repository: "github.com/acme/shop", Branch: "main", Environment: "production"}.ToApplication(uuid.New(), tn.ID, "shop")
	if err != nil {
		t.Fatal(err)
	}
	plain := domain.Application{ID: uuid.New(), TenantID: tn.ID, Slug: "plain", Name: "plain", CreatedAt: time.Now().UTC()}
	for i := 0; i < 2; i++ { // saved twice: an edit is not a version
		for _, a := range []domain.Application{shop, plain} {
			if err := sys.SaveApplication(ctx, a); err != nil {
				t.Fatal(err)
			}
		}
	}
	read := func(slug string) domain.AppSummary {
		t.Helper()
		list, err := app.ApplicationSummaries(ctx, tn.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range list {
			if s.Slug == slug {
				d, err := app.ApplicationDetail(ctx, tn.ID, s.ID)
				if err != nil || d.Version != s.Version || d.Repository != s.Repository || d.Branch != s.Branch || d.Type != s.Type || d.Environment != s.Environment {
					t.Fatalf("the page and the list differ: %+v %+v %v", d, s, err)
				}
				return s
			}
		}
		t.Fatalf("%s is not listed", slug)
		return domain.AppSummary{}
	}
	if s := read("shop"); s.Type != "repo" || s.Repository != "github.com/acme/shop" || s.Branch != "main" || s.Environment != "production" || s.Version != "" {
		t.Fatalf("shop: %+v", s)
	}
	if s := read("plain"); s.Type != "" || s.Repository != "" || s.Branch != "" || s.Version != "" {
		t.Fatalf("plain: %+v", s)
	}
	for i, tag := range []string{"v1.9.0", "v1.10.0"} {
		if _, err := sys.Pool().Exec(ctx, `INSERT INTO application_release (tenant_id, application_id, tag, commit_sha, ingest_run_id, first_seen, last_seen)
			VALUES ($1, $2, $3, '', $4, now() + $5::int * interval '1 minute', now())`, tn.ID, shop.ID, tag, uuid.New(), i); err != nil {
			t.Fatal(err)
		}
	}
	if s := read("shop"); s.Version != "v1.10.0" {
		t.Fatalf("version %q, want the latest release", s.Version)
	}
	if s := read("plain"); s.Version != "" {
		t.Fatalf("another application's release: %q", s.Version)
	}
}
