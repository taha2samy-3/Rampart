package store_test

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/store"
	"rampart/internal/workflow"
)

// clearRecompute takes away the flags that are there now.
func clearRecompute(ctx context.Context, st store.Store, tenant uuid.UUID) error {
	mark, err := st.SLARecomputeMark(ctx, tenant)
	if err != nil {
		return err
	}
	return st.ClearSLARecompute(ctx, tenant, mark)
}

// A policy or an application that changes while the findings are scored is scored again: its flag outlives the clearing (D294).
func TestSLARecompute_AChangeMeanwhileKeepsItsFlag_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	h.formatHint = "semgrep"
	h.waitRun(h.uploadAndComplete(semgrepReport(semgrepResult("rule.a", "a.go", 3)), domain.UploadContext{Repository: "github.com/acme/shop", Branch: "main"}))
	flagged := func() bool {
		t.Helper()
		ids, err := h.sys.TenantsNeedingSLARecompute(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(ids, h.tenant)
	}
	high := 450
	for name, change := range map[string]func() error{
		"a policy": func() error {
			high++
			return h.sys.SaveRiskPolicy(ctx, h.tenant, apply.PolicyObject{Namespace: "ns", Name: "default", Spec: fmt.Appendf(nil, `{"base": {"high": %d}}`, high)})
		},
		"an application": func() error {
			_, err := h.sys.Pool().Exec(ctx, `UPDATE application SET rescore_needed = TRUE WHERE tenant_id = $1`, h.tenant)
			return err
		},
	} {
		if err := change(); err != nil {
			t.Fatal(err)
		}
		mark, err := h.store.SLARecomputeMark(ctx, h.tenant)
		if err != nil {
			t.Fatal(err)
		}
		if err := change(); err != nil { // the same flag again, while the findings are scored
			t.Fatal(err)
		}
		if err := h.store.ClearSLARecompute(ctx, h.tenant, mark); err != nil {
			t.Fatal(err)
		}
		if !flagged() {
			t.Errorf("%s: the change that came meanwhile was forgotten", name)
		}
		if err := clearRecompute(ctx, h.store, h.tenant); err != nil {
			t.Fatal(err)
		}
		if flagged() {
			t.Errorf("%s: the flag stays although nothing changed", name)
		}
	}
	if err := h.store.ClearSLARecompute(ctx, h.tenant, "{}"); err != nil {
		t.Errorf("nothing was flagged: %v", err)
	}
}

// A warning is marked as given only together with its message, so one that could not be written is given the next time (D294).
func TestWarnings_TheMarkerComesWithItsMessage_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	ctx, now := context.Background(), time.Now().UTC()
	h.formatHint = "semgrep"
	h.waitRun(h.uploadAndComplete(semgrepReport(semgrepResult("rule.a", "a.go", 3)), domain.UploadContext{Repository: "github.com/acme/shop", Branch: "main"}))
	if _, err := h.sys.Pool().Exec(ctx, `UPDATE finding SET sla_due_date = $2, sla_breached_at = NULL, sla_paused_at = NULL, sla_warned_at = NULL WHERE tenant_id = $1`, h.tenant, now.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	same := domain.NewID()
	if err := h.store.CreateNotification(ctx, h.tenant, &domain.Notification{ID: same, Kind: domain.NotifyReport, Title: "there already"}); err != nil {
		t.Fatal(err)
	}
	with := func(id uuid.UUID) func([]domain.DueSoon) *domain.Notification {
		return func(l []domain.DueSoon) *domain.Notification {
			return &domain.Notification{ID: id, Kind: domain.NotifySLADueSoon, Title: l[0].Title}
		}
	}
	if due, note, err := h.store.WarnSLADueSoon(ctx, h.tenant, now, 24*time.Hour, with(same)); err == nil || len(due) != 0 || note != nil {
		t.Fatalf("the message could not be written: %v %v %v", due, note, err)
	}
	for name, build := range map[string]func([]domain.DueSoon) *domain.Notification{
		"nothing makes the message": nil,
		"there is no message":       func([]domain.DueSoon) *domain.Notification { return nil },
	} {
		if due, note, err := h.store.WarnSLADueSoon(ctx, h.tenant, now, 24*time.Hour, build); err == nil || len(due) != 0 || note != nil {
			t.Fatalf("%s: %v %v %v", name, due, note, err)
		}
	}
	due, note, err := h.store.WarnSLADueSoon(ctx, h.tenant, now, 24*time.Hour, with(uuid.Nil))
	if err != nil || len(due) != 1 || note == nil {
		t.Fatalf("it is given the next time: %v %v %v", due, note, err)
	}
	list, _, err := h.store.ListNotifications(ctx, h.tenant, "u", 50)
	if err != nil || !slices.ContainsFunc(list, func(n domain.Notification) bool { return n.ID == note.ID }) {
		t.Fatalf("the message is not there: %v %v", list, err)
	}
	if due, note, err = h.store.WarnSLADueSoon(ctx, h.tenant, now, 24*time.Hour, with(uuid.Nil)); err != nil || len(due) != 0 || note != nil {
		t.Errorf("given twice: %v %v %v", due, note, err)
	}

	f := findingByRule(t, h, "rule.a")
	if _, err := workflow.New(h.store).Request(ctx, h.tenant, "user:boss@acme.example", domain.RiskAcceptanceRequest{
		FindingIDs: []uuid.UUID{f.ID}, Justification: "behind the VPN", ExpiresAt: now.Add(10 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	ending := func(id uuid.UUID) func(domain.ExpiringAcceptance) *domain.Notification {
		return func(e domain.ExpiringAcceptance) *domain.Notification {
			return &domain.Notification{ID: id, Kind: domain.NotifyAcceptanceEnding, Title: e.Justification}
		}
	}
	if list, notes, err := h.store.WarnExpiringAcceptances(ctx, h.tenant, now, ending(same)); err == nil || len(list)+len(notes) != 0 {
		t.Fatalf("the message could not be written: %v %v %v", list, notes, err)
	}
	for name, build := range map[string]func(domain.ExpiringAcceptance) *domain.Notification{
		"nothing makes the message": nil,
		"there is no message":       func(domain.ExpiringAcceptance) *domain.Notification { return nil },
	} {
		if list, notes, err := h.store.WarnExpiringAcceptances(ctx, h.tenant, now, build); err == nil || len(list)+len(notes) != 0 {
			t.Fatalf("%s: %v %v %v", name, list, notes, err)
		}
	}
	if list, notes, err := h.store.WarnExpiringAcceptances(ctx, h.tenant, now, ending(uuid.Nil)); err != nil || len(list) != 1 || len(notes) != 1 {
		t.Fatalf("it is given the next time: %v %v %v", list, notes, err)
	}
}
