package store_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"rampart/internal/domain"
	"rampart/internal/enrich"
)

// The SPDX licence list is read as a feed, replaced as a whole, kept when a round fails, and removed when it is switched
// off; the application reads it and cannot write it (D204).
func TestSPDXLicenses_OnPostgreSQL(t *testing.T) {
	ctx := context.Background()
	app, sys := setupStores(t, ctx)
	body, status := "", http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	syncer := enrich.NewFeedSyncer(sys.Pool())
	spec := &domain.FeedMirrorSpec{SPDXLicenses: &domain.FeedSource{URL: srv.URL}}
	round := func(only string) error {
		off := false
		spec.KEV, spec.EPSS = &domain.FeedMirrorSource{Enabled: &off}, &domain.FeedMirrorSource{Enabled: &off}
		return syncer.SyncAll(ctx, enrich.FeedConfig{AllowLoopback: true, Only: only,
			Mirror: func(context.Context) (*domain.FeedMirrorSpec, error) { return spec, nil }}, slog.Default())
	}
	t.Cleanup(func() { _, _ = sys.Pool().Exec(ctx, `DELETE FROM spdx_license`) })

	body = `{"licenseListVersion":"3.28.0","releaseDate":"2026-05-01","licenses":[{"licenseId":"MIT","name":"MIT License","isOsiApproved":true,"isFsfLibre":true},
		{"licenseId":"JSON","name":"JSON License","isOsiApproved":false,"isFsfLibre":false},{"licenseId":"GPL-2.0","name":"GPL","isOsiApproved":true,"isDeprecatedLicenseId":true}]}`
	if err := round("spdx_licenses"); err != nil {
		t.Fatal(err)
	}
	l, err := app.ListSPDXLicenses(ctx)
	if err != nil || len(l.Items) != 3 || l.Version != "3.28.0" || l.ReleasedAt == nil || l.ReleasedAt.Format("2006-01-02") != "2026-05-01" {
		t.Fatalf("%+v %v", l, err)
	}
	gpl, js, mit := l.Items[0], l.Items[1], l.Items[2]
	if !gpl.OSIApproved || !gpl.Deprecated || js.Deprecated || mit.Deprecated || gpl.FSFLibre != nil || js.OSIApproved || js.FSFLibre == nil || *js.FSFLibre || mit.FSFLibre == nil || !*mit.FSFLibre {
		t.Fatalf("flags: %+v", l.Items)
	}
	if st, err := syncer.GetFeedState(ctx, "spdx_licenses"); err != nil || st.Status != "success" || st.Records != 3 {
		t.Fatalf("feed state: %+v %v", st, err)
	}

	for name, bad := range map[string]func(){"a page that is not the list": func() { body = `{}` }, "an error": func() { status = 500 }} {
		bad()
		if err := round("spdx_licenses"); err == nil {
			t.Fatalf("%s: the round must fail", name)
		}
		_ = round("") // a round of every feed prunes what is switched off, and this one is on
		if l, _ := app.ListSPDXLicenses(ctx); len(l.Items) != 3 {
			t.Fatalf("%s: the last good list must stay, got %d", name, len(l.Items))
		}
	}
	status, body = http.StatusOK, `{"licenseListVersion":"3.29.0","releaseDate":"2026-09-16T00:00:00Z","licenses":[{"licenseId":"MIT","name":"MIT License","isOsiApproved":true}]}`
	if err := round("spdx_licenses"); err != nil {
		t.Fatal(err)
	}
	if l, _ := app.ListSPDXLicenses(ctx); len(l.Items) != 1 || l.Version != "3.29.0" || l.Items[0].FSFLibre != nil {
		t.Fatalf("a new release replaces the list: %+v", l)
	}

	if _, err := app.Pool().Exec(ctx, `UPDATE spdx_license SET osi_approved = false`); err == nil {
		t.Fatal("rampart_app must not write the list")
	}
	spec = &domain.FeedMirrorSpec{}
	if err := round(""); err != nil {
		t.Fatal(err)
	}
	if l, err := app.ListSPDXLicenses(ctx); err != nil || len(l.Items) != 0 || l.Items == nil || l.Version != "" {
		t.Fatalf("switched off, the list goes: %+v %v", l, err)
	}
}
