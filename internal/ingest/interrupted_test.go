package ingest_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/integrations"
	"rampart/internal/jobs"
	"rampart/internal/objectstore"
)

// cutOff is a store whose reports end in the middle: from the given opening on, a read calls stop and fails with why.
type cutOff struct {
	*objectstore.Memory
	from int
	stop func()
	why  error
	// careful is whether the last opening was for a careful reading.
	careful bool
}

func (c *cutOff) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	c.careful = integrations.IsCareful(ctx)
	rc, err := c.Memory.Open(ctx, key)
	if c.from--; err != nil || c.from > 0 {
		return rc, err
	}
	return struct {
		io.Reader
		io.Closer
	}{io.MultiReader(io.LimitReader(rc, 500), c), rc}, nil
}

func (c *cutOff) Read([]byte) (int, error) {
	c.stop()
	return 0, c.why
}

// doneStore refuses to save for a job that was cancelled, as PostgreSQL does.
type doneStore struct{ *ingest.MemoryStore }

func (s doneStore) UpdateIngestRun(ctx context.Context, run *domain.IngestRun) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return s.MemoryStore.UpdateIngestRun(ctx, run)
}

// D285: a server that stops while it reads a report says nothing about the report. Another one reads it, and it is not lost.
func TestHandleParse_TheServerStops(t *testing.T) {
	report, err := os.ReadFile("../testdata/reports/sarif/semgrep.sarif")
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		attempt   int
		cancel    bool
		corrupt   bool
		permanent bool
		status    domain.IngestRunStatus
		reason    string
	}{
		"it stops":                         {1, true, false, false, domain.RunQueued, ""},
		"it stops at the last attempt":     {jobs.ParseMaxAttempts, true, false, true, domain.RunFailed, ingest.ErrCodeRetriesExhausted},
		"storage read fails transiently":   {1, false, false, false, domain.RunQueued, ""},
		"the report itself cannot be read": {1, false, true, true, domain.RunFailed, ingest.ErrCodeParse},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			st := doneStore{ingest.NewMemoryStore()}
			src := report
			objects := &cutOff{Memory: objectstore.NewMemory(), from: 1, stop: func() {}, why: errors.New("broken")}
			if c.cancel {
				objects.stop, objects.why = cancel, context.Canceled
			} else if c.corrupt {
				// With verifyAndSpoolUpload pinning the stream before parsing, test a truncated report that fails in Process.
				src = report[:500]
				objects.from = 1000
			}
			run := queuedRun(t, st.MemoryStore, objects.Memory, src)
			p := ingest.NewProcessor(st, nil, objects, nil)
			args := jobs.ParseJobArgs{TenantID: run.TenantID, IngestRunID: run.ID}

			err := p.HandleParse(ctx, args, c.attempt)
			got, _ := st.GetIngestRun(t.Context(), run.TenantID, run.ID)
			if err == nil || jobs.IsPermanent(err) != c.permanent || got.Status != c.status || got.Error != c.reason || (got.FinishedAt != nil) != c.permanent {
				t.Fatalf("%v; the run is %s (%q), ended %v", err, got.Status, got.Error, got.FinishedAt)
			}
			if c.permanent {
				return
			}
			// The next server. The first one said that it stops, so nothing is wrong with the report.
			objects.from = 1000
			if err := ingest.NewProcessor(st, nil, objects, nil).HandleParse(t.Context(), args, 2); err != nil {
				t.Fatal(err)
			}
			if got, _ = st.GetIngestRun(t.Context(), run.TenantID, run.ID); got.Status != domain.RunCompleted || got.Stats.Created == 0 {
				t.Errorf("read again: %s, %+v", got.Status, got.Stats)
			}
			if objects.careful {
				t.Error("a server that was stopped is no reason to read slowly")
			}
		})
	}
}

// A server that ended without a word may have ended because of the report or its parser. The next one reads it so that it can stop it.
func TestHandleParse_TheServerIsLost(t *testing.T) {
	report, err := os.ReadFile("../testdata/reports/sarif/semgrep.sarif")
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []domain.IngestRunStatus{domain.RunQueued, domain.RunParsing, domain.RunMerging} {
		st := ingest.NewMemoryStore()
		objects := &cutOff{Memory: objectstore.NewMemory(), from: 1000}
		run := queuedRun(t, st, objects.Memory, report)
		run.Status = status
		if err := st.UpdateIngestRun(t.Context(), run); err != nil {
			t.Fatal(err)
		}
		if err := ingest.NewProcessor(st, nil, objects, nil).HandleParse(t.Context(), jobs.ParseJobArgs{TenantID: run.TenantID, IngestRunID: run.ID}, 2); err != nil {
			t.Fatal(err)
		}
		got, _ := st.GetIngestRun(t.Context(), run.TenantID, run.ID)
		if got.Status != domain.RunCompleted || got.Stats.Created == 0 || objects.careful != (status != domain.RunQueued) {
			t.Errorf("it was %s: careful %v, and the run is %s with %+v", status, objects.careful, got.Status, got.Stats)
		}
	}
}

// queuedRun is an uploaded report that waits to be read.
func queuedRun(t *testing.T, st *ingest.MemoryStore, objects *objectstore.Memory, report []byte) *domain.IngestRun {
	t.Helper()
	ctx, now, tenant := t.Context(), time.Now().UTC(), uuid.New()
	app := &domain.Application{ID: uuid.New(), TenantID: tenant, Slug: "shop", Name: "shop", CreatedAt: now}
	asset := &domain.Asset{ID: uuid.New(), TenantID: tenant, ApplicationID: &app.ID, Type: domain.AssetRepository, Key: "github.com/acme/shop", Active: true, FirstSeen: now, LastSeen: now}
	sum := sha256.Sum256(report)
	up := &domain.Upload{ID: uuid.New(), TenantID: tenant, ScanSourceID: uuid.New(), ObjectRef: "reports/one", SHA256: hex.EncodeToString(sum[:]), SizeBytes: int64(len(report)), Status: "completed", CreatedAt: now}
	run := &domain.IngestRun{ID: uuid.New(), TenantID: tenant, ScanSourceID: up.ScanSourceID, UploadID: &up.ID, ApplicationID: app.ID, AssetID: asset.ID, Track: "main", Status: domain.RunQueued, CreatedAt: now}
	objects.Put(up.ObjectRef, report)
	for _, err := range []error{st.CreateApplication(ctx, app), st.CreateAsset(ctx, asset), st.CreateUpload(ctx, up), st.CreateIngestRun(ctx, run)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return run
}
