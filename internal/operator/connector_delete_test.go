package operator_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/operator"
	"rampart/internal/store"
)

// connectorGone answers a deletion as PostgreSQL does (store.PostgresStore.DeleteConnector): a row that is not there is an
// error. The store in memory answers nil, which is why no test saw the resource that could not be deleted (D255).
type connectorGone struct {
	*apply.MemoryConfigStore
	err error
}

func (s connectorGone) DeleteConnector(context.Context, uuid.UUID, string) error { return s.err }

func TestDeletingAConnectorThatWasNeverStored(t *testing.T) {
	broken := errors.New("connection refused")
	for name, tc := range map[string]struct {
		err      error
		wantDone bool
	}{
		"stored":           {nil, true},
		"never stored":     {store.ErrConnectorNotFound, true},
		"database is down": {broken, false}, // the finalizer stays, and the operator tries again
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			st := connectorGone{apply.NewMemoryConfigStore(), tc.err}
			op := operator.NewOperator(st, nil, nil, nil)
			if _, err := op.ReconcileTenant(ctx, &operator.TenantCR{
				Metadata: operator.Metadata{Name: "acme"},
				Spec:     operator.TenantSpec{DisplayName: "Acme", Namespaces: []string{"acme-ns"}},
			}); err != nil {
				t.Fatal(err)
			}
			cr := &operator.ConnectorCR{
				Metadata: operator.Metadata{Name: "old-type", Namespace: "acme-ns"},
				Spec:     domain.ConnectorSpec{Type: "removedType"},
			}
			_, done, err := op.FinalizeConnector(ctx, cr)
			if done != tc.wantDone || (err == nil) != tc.wantDone {
				t.Errorf("done = %v, err = %v; want done = %v", done, err, tc.wantDone)
			}
		})
	}
}
