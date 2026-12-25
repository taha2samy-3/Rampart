package ingest

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"rampart/internal/domain"
)

type heldMessages struct{ sent []*domain.Notification }

func (m *heldMessages) RouteIngestRunFindings(context.Context, uuid.UUID, string, []*domain.Finding) []error {
	return nil
}

func (m *heldMessages) RoutePolicyNotification(_ context.Context, _ uuid.UUID, n *domain.Notification, _, _ string, _ []string) []error {
	m.sent = append(m.sent, n)
	return nil
}

// D251: several held closes of one run are one message, whose address opens those of the run.
func TestSeveralHeldClosesOfOneRunAreOneMessage(t *testing.T) {
	st := NewMemoryStore()
	p := NewProcessor(st, nil, nil, nil)
	out := &heldMessages{}
	p.SetNotificationRouter(out)
	run := &domain.IngestRun{ID: uuid.New(), TenantID: uuid.New(), ApplicationID: uuid.New()}
	held := []*domain.HeldClose{{ID: uuid.New(), FindingIDs: make([]uuid.UUID, 30)}, {ID: uuid.New(), FindingIDs: make([]uuid.UUID, 25)}}
	p.announceHeld(t.Context(), run, held)
	p.announceHeld(t.Context(), run, nil)
	if len(out.sent) != 1 || st.NotificationCount(run.TenantID, domain.NotifyCloseHeld) != 1 {
		t.Fatalf("sent %d, in the app %d", len(out.sent), st.NotificationCount(run.TenantID, domain.NotifyCloseHeld))
	}
	if n := out.sent[0]; n.Link != "/workflow?tab=held_closes&run_id="+run.ID.String() || !strings.HasPrefix(n.Title, "Closing 55 findings of ") {
		t.Fatalf("the message: %+v", n)
	}
}
