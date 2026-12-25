package ingest_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/integrations"
)

// D251: a close that the guard holds is said once for the run, in the app and to the connectors, with the application's name
// and an address that opens it. A close that is not held, or a run that failed, says nothing.
func TestAHeldCloseIsAnnounced(t *testing.T) {
	ctx := context.Background()
	st := ingest.NewMemoryStore()
	registry := integrations.DefaultRegistry()
	parser, err := registry.GetParser("cluster:gitleaks")
	if err != nil {
		t.Fatal(err)
	}
	p := ingest.NewProcessor(st, registry, nil, nil)
	router := &mockIngestRouter{}
	p.SetNotificationRouter(router)

	tenant := uuid.New()
	app := &domain.Application{ID: uuid.New(), TenantID: tenant, Slug: "payments-api", Name: "Payments API"}
	if err := st.CreateApplication(ctx, app); err != nil {
		t.Fatal(err)
	}
	source, asset := uuid.New(), uuid.New()
	at := time.Now().UTC().Add(-time.Hour)
	scan := func(leaks int) *domain.IngestRun {
		t.Helper()
		at = at.Add(time.Minute)
		var report []map[string]any
		for i := range leaks {
			report = append(report, map[string]any{"Description": "AWS key", "StartLine": i + 1, "EndLine": i + 1, "File": fmt.Sprintf("config-%d.json", i),
				"Secret": fmt.Sprintf("AKIAIOSFODNN7EXAM%03d", i), "RuleID": "aws-access-token"})
		}
		b, _ := json.Marshal(report)
		run := &domain.IngestRun{ID: uuid.New(), TenantID: tenant, ApplicationID: app.ID, ScanSourceID: source, AssetID: asset, Status: domain.RunMerging}
		res, err := p.Process(ctx, ingest.ProcessParams{Run: run, Parser: parser, ScanFinished: at,
			Open: func(context.Context) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(string(b))), nil }})
		if err != nil {
			t.Fatal(err)
		}
		if held := res.Reason == "close_held"; held != (leaks == 1) {
			t.Fatalf("a scan with %d leaks: %+v", leaks, res)
		}
		return run
	}

	scan(40)
	scan(35) // five are closed without a question
	if len(router.sent) != 0 || st.NotificationCount(tenant, domain.NotifyCloseHeld) != 0 {
		t.Fatalf("nothing waits, and it was announced: %+v", router.sent)
	}
	run := scan(1)
	if len(router.sent) != 1 || st.NotificationCount(tenant, domain.NotifyCloseHeld) != 1 {
		t.Fatalf("one held close: %d messages, %d in the app", len(router.sent), st.NotificationCount(tenant, domain.NotifyCloseHeld))
	}
	got := router.sent[0]
	if got.note.Kind != domain.NotifyCloseHeld || got.severity != "high" || got.app != "Payments API" ||
		got.note.Title != "Closing 34 findings of Payments API waits for a decision" || !strings.Contains(got.note.Body, run.ID.String()[:8]) {
		t.Fatalf("the message: %+v %+v", got, got.note)
	}
	if id, ok := strings.CutPrefix(got.note.Link, "/workflow?tab=held_closes&sel="); !ok || uuid.Validate(id) != nil {
		t.Fatalf("the link opens nothing: %s", got.note.Link)
	}
}
