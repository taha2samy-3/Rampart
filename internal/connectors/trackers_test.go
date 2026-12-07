package connectors_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/connectors"
	"rampart/internal/domain"
)

type stubTrackerStore struct {
	connectors []domain.Connector
	trackers   []domain.TicketTracker
	ext        map[string]domain.StoredTrackerObject
}

func (s *stubTrackerStore) ListConnectors(context.Context, uuid.UUID, ...domain.ConnectorType) ([]domain.Connector, error) {
	return s.connectors, nil
}
func (s *stubTrackerStore) SaveConnector(context.Context, uuid.UUID, domain.Connector) error {
	return nil
}
func (s *stubTrackerStore) ListTicketTrackers(context.Context, uuid.UUID) ([]domain.TicketTracker, error) {
	return s.trackers, nil
}
func (s *stubTrackerStore) SaveTicketTracker(context.Context, domain.TicketTracker) error {
	return nil
}
func (s *stubTrackerStore) DeleteTicketTracker(context.Context, uuid.UUID, string, string) error {
	return nil
}
func (s *stubTrackerStore) GetTicketTracker(context.Context, uuid.UUID, string, string) (*domain.TicketTracker, error) {
	return nil, nil
}
func (s *stubTrackerStore) ListTrackers(context.Context, uuid.UUID) ([]domain.StoredTrackerObject, error) {
	return nil, nil
}
func (s *stubTrackerStore) GetTracker(_ context.Context, _ uuid.UUID, scope, _, name string) (domain.StoredTrackerObject, bool, error) {
	v, ok := s.ext[scope+":"+name]
	return v, ok, nil
}

func TestDefaultTrackerResolver_RejectsRemovedBuiltins(t *testing.T) {
	ctx := context.Background()
	tenantID := uuid.New()
	for _, tp := range []domain.ConnectorType{domain.ConnectorTypeJira, domain.ConnectorTypeGitHub} {
		st := &stubTrackerStore{
			connectors: []domain.Connector{{
				Name: "legacy-" + string(tp),
				Type: tp,
				Spec: domain.ConnectorSpec{
					Type:      tp,
					Ticketing: &domain.ConnectorTicketingPolicy{OnCritical: true},
				},
			}},
		}
		res := connectors.NewDefaultTrackerResolver(st, nil, nil, "")
		if _, err := res.ResolveTracker(ctx, tenantID); err == nil || !strings.Contains(err.Error(), "Slice 6") {
			t.Fatalf("%s: expected Slice 6 removal error, got %v", tp, err)
		}
	}
}

func critical() *domain.Finding {
	return &domain.Finding{
		ID:                uuid.New(),
		Title:             "SQL injection in checkout",
		Description:       "Unsanitized query parameter",
		Severity:          domain.SeverityCritical,
		RiskScore:         940,
		RiskBand:          "critical",
		RuleID:            "sql-inj",
		RuleScannerFamily: "semgrep",
		OccurrenceCount:   2,
	}
}

func loopbackClient() *connectors.SafeClient {
	return connectors.NewSafeClientWithConfig(connectors.SafeClientConfig{
		Allowlist:     &domain.PlatformSSRFAllowlist{AllowLoopback: true},
		AllowLoopback: true,
	})
}
