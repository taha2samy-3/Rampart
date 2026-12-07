package operator_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/config/apply"
	"rampart/internal/operator"
)

type ttSecretProv map[string][]byte

func (m ttSecretProv) GetSecret(_ context.Context, ns, name, key string) ([]byte, error) {
	if b, ok := m[ns+"/"+name+"/"+key]; ok {
		return b, nil
	}
	return nil, fmt.Errorf("missing secret %s/%s/%s", ns, name, key)
}

type ttSecretStore map[string][]byte

func (m ttSecretStore) SaveSecretMaterial(_ context.Context, tenantID uuid.UUID, key string, val []byte) error {
	m[tenantID.String()+":"+key] = val
	return nil
}

func (m ttSecretStore) DeleteSecretMaterialPrefix(_ context.Context, _ uuid.UUID, _ string) error {
	return nil
}

func TestTicketTracker_ReconciledRefusedAndFinalized(t *testing.T) {
	ctx := context.Background()
	store := apply.NewMemoryConfigStore()
	secrets := ttSecretProv{"acme-ns/jira-creds/token": []byte("s3cr3t")}
	secretStore := ttSecretStore{}
	op := operator.NewOperator(store, secrets, secretStore, nil)

	if _, err := op.ReconcileTenant(ctx, &operator.TenantCR{
		Metadata: operator.Metadata{Name: "acme"},
		Spec:     operator.TenantSpec{DisplayName: "Acme", Namespaces: []string{"acme-ns"}},
	}); err != nil {
		t.Fatal(err)
	}

	st, err := op.ReconcileTicketTracker(ctx, &operator.PolicyCR{
		Metadata: operator.Metadata{Name: "jira-binding", Namespace: "acme-ns", Generation: 2},
		Spec: map[string]any{
			"trackerRef":           map[string]any{"scope": "cluster", "name": "jira-container"},
			"credentialsSecretRef": map[string]any{"name": "jira-creds", "key": "token"},
			"defaultProject":       "SEC",
			"ticketing":            map[string]any{"onCritical": true, "minBand": "high", "maxPerHour": 25},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r := st.GetCondition("Ready"); r == nil || r.Status != "True" {
		t.Fatalf("expected Ready=True, got %+v", st.Conditions)
	}

	// Cross-namespace tenant ref -> Ready=False
	badSt, err := op.ReconcileTicketTracker(ctx, &operator.PolicyCR{
		Metadata: operator.Metadata{Name: "bad", Namespace: "acme-ns"},
		Spec: map[string]any{
			"trackerRef": map[string]any{"scope": "tenant", "namespace": "other-ns", "name": "x"},
		},
	})
	if err != nil || (badSt.GetCondition("Ready") != nil && badSt.GetCondition("Ready").Status == "True") {
		t.Fatalf("expected Ready=False for cross-namespace ref, got err=%v cond=%+v", err, badSt.Conditions)
	}

	// Finalize removes it
	if _, done, err := op.FinalizeTicketTracker(ctx, &operator.PolicyCR{
		Metadata: operator.Metadata{Name: "jira-binding", Namespace: "acme-ns"},
	}); err != nil || !done {
		t.Fatalf("FinalizeTicketTracker: done=%v err=%v", done, err)
	}
}
