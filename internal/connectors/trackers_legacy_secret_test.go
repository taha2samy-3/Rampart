package connectors

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/domain"
	trackerclient "rampart/internal/tracker/client"
)

type namedTrackers struct{ list []domain.TicketTracker }

func (namedTrackers) ListConnectors(context.Context, uuid.UUID, ...domain.ConnectorType) ([]domain.Connector, error) {
	return nil, nil
}
func (namedTrackers) SaveTicketTracker(context.Context, domain.TicketTracker) error { return nil }
func (namedTrackers) DeleteTicketTracker(context.Context, uuid.UUID, string, string) error {
	return nil
}
func (namedTrackers) GetTicketTracker(context.Context, uuid.UUID, string, string) (*domain.TicketTracker, error) {
	return nil, nil
}
func (n namedTrackers) ListTicketTrackers(context.Context, uuid.UUID) ([]domain.TicketTracker, error) {
	return n.list, nil
}

type keyedSecrets map[string]string

func (k keyedSecrets) GetSecretMaterial(_ context.Context, _ uuid.UUID, key string) ([]byte, error) {
	if v, ok := k[key]; ok {
		return []byte(v), nil
	}
	return nil, errors.New("not found")
}

// Right after an upgrade the secret is still under the name alone. It is used only when it can belong to nobody else.
func TestTicketTracker_TheSecretOfAnEarlierVersion(t *testing.T) {
	tracker := func(ns string) domain.TicketTracker {
		return domain.TicketTracker{Namespace: ns, Name: "jira", Enabled: true, Spec: domain.TicketTrackerSpec{CredentialsSecretRef: domain.SecretKeyRef{Name: "s"}}}
	}
	old, stored := domain.LegacyTicketTrackerSecretStorageKey("jira", "credentials"), domain.TicketTrackerSecretStorageKey("a", "jira", "credentials")
	dialled := errors.New("dialled")
	for name, c := range map[string]struct {
		secrets keyedSecrets
		list    []domain.TicketTracker
		found   bool
	}{
		"only the old one":                   {keyedSecrets{old: "x"}, []domain.TicketTracker{tracker("a")}, true},
		"only the new one":                   {keyedSecrets{stored: "x"}, []domain.TicketTracker{tracker("a"), tracker("b")}, true},
		"the old one, and two have the name": {keyedSecrets{old: "x"}, []domain.TicketTracker{tracker("a"), tracker("b")}, false},
		"none":                               {keyedSecrets{}, []domain.TicketTracker{tracker("a")}, false},
	} {
		r := NewDefaultTrackerResolver(namedTrackers{c.list}, c.secrets, nil, "")
		r.SetTrackerDialer(func(trackerclient.DialConfig) (*trackerclient.Client, error) { return nil, dialled })
		_, err := r.resolveTicketTracker(context.Background(), domain.NewID(), "t", tracker("a"))
		if missing := err != nil && !errors.Is(err, dialled) && strings.Contains(err.Error(), "could not be read"); missing == c.found {
			t.Errorf("%s: %v", name, err)
		}
	}
}
