package operator_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/exception"
	"rampart/internal/operator"
)

// withStates is a store in which the server recorded how far it is with the exceptions.
type withStates struct {
	*apply.MemoryConfigStore
	states []exception.State
}

func (s *withStates) ExceptionStates(context.Context, uuid.UUID) ([]exception.State, error) {
	return s.states, nil
}

// The status of an Exception says what became of it: nothing yet, a request that waits, an acceptance, or why there is none (D231).
func TestException_StatusSaysWhatBecameOfIt(t *testing.T) {
	ctx := context.Background()
	mem := apply.NewMemoryConfigStore()
	if _, err := apply.NewApplier(mem).ApplyDocument(ctx, []byte("apiVersion: rampart.aspm.dev/v1alpha1\nkind: Tenant\nmetadata:\n  name: acme\nspec:\n  namespaces: [acme-ns]\n")); err != nil {
		t.Fatal(err)
	}
	st := &withStates{MemoryConfigStore: mem}
	op := operator.NewOperator(st, nil, nil, nil)
	spec := map[string]any{"condition": "finding.kev", "justification": "why", "owner": "sara@acme.example", "expiresAt": "2027-03-01T00:00:00Z"}
	cr := func(namespace string, spec map[string]any) *operator.PolicyCR {
		return &operator.PolicyCR{Metadata: operator.Metadata{Name: "vpn", Namespace: namespace, Generation: 1}, Spec: spec}
	}
	e, err := exception.Parse([]byte(`{"condition":"finding.kev","justification":"why","owner":"sara@acme.example","expiresAt":"2027-03-01T00:00:00Z"}`))
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	state := func(over func(*exception.State)) []exception.State {
		s := exception.State{Namespace: "acme-ns", Name: "vpn", SpecHash: e.Hash(), AcceptanceID: &id, Status: domain.AcceptanceApproved, Findings: 5, Held: 4, Approver: "user:boss@acme.example"}
		over(&s)
		return []exception.State{{Namespace: "acme-ns", Name: "other", SpecHash: e.Hash(), Problem: "not this one"}, s}
	}
	for name, c := range map[string]struct {
		cr                   *operator.PolicyCR
		states               []exception.State
		status, reason, says string
	}{
		"nothing yet":    {cr("acme-ns", spec), nil, "Unknown", "Pending", "waiting for the server"},
		"an older spec":  {cr("acme-ns", spec), state(func(s *exception.State) { s.SpecHash = "old" }), "Unknown", "Pending", "waiting for the server"},
		"in the way":     {cr("acme-ns", spec), state(func(s *exception.State) { s.AcceptanceID, s.Problem = nil, "412 findings match" }), "False", "NotAccepted", "412 findings match"},
		"waits":          {cr("acme-ns", spec), state(func(s *exception.State) { s.Status = domain.AcceptancePending }), "Unknown", "AwaitingApproval", "5 findings match"},
		"approved":       {cr("acme-ns", spec), state(func(*exception.State) {}), "True", "Approved", "4 findings are accepted until 2027-03-01T00:00:00Z"},
		"full":           {cr("acme-ns", spec), state(func(s *exception.State) { s.Problem = "it is full" }), "True", "Approved", "; it is full"},
		"rejected":       {cr("acme-ns", spec), state(func(s *exception.State) { s.Status, s.DecisionNote = domain.AcceptanceRejected, "too broad" }), "False", "Rejected", "rejected by user:boss@acme.example: too broad"},
		"revoked":        {cr("acme-ns", spec), state(func(s *exception.State) { s.Status = domain.AcceptanceRevoked }), "False", "Revoked", "revoked by user:boss@acme.example"},
		"ended":          {cr("acme-ns", spec), state(func(s *exception.State) { s.Status = domain.AcceptanceExpired }), "False", "Expired", "2027-03-01"},
		"misspelt field": {cr("acme-ns", map[string]any{"condition": "finding.kevv", "justification": "why", "owner": "sara@acme.example", "expiresAt": "2027-03-01T00:00:00Z"}), nil, "False", "InvalidSpec", "kevv"},
		"no tenant":      {cr("nobody", spec), nil, "False", "TenantNotFound", ""},
	} {
		st.states = c.states
		got, err := op.ReconcileException(ctx, c.cr)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r := got.GetCondition("Ready"); r == nil || r.Status != c.status || r.Reason != c.reason || !strings.Contains(r.Message, c.says) {
			t.Errorf("%s: %+v", name, r)
		}
	}
	tn, err := mem.GetTenantByNamespace(ctx, "acme-ns")
	if err != nil {
		t.Fatal(err)
	}
	if list, _ := mem.ListPoliciesByKind(ctx, tn.ID, exception.Kind); len(list) != 1 {
		t.Fatalf("stored: %+v", list)
	}
	if _, done, err := op.FinalizeException(ctx, cr("acme-ns", nil)); err != nil || !done {
		t.Fatalf("finalize: %v %v", done, err)
	}
	if list, _ := mem.ListPoliciesByKind(ctx, tn.ID, exception.Kind); len(list) != 0 {
		t.Errorf("a deleted exception is still stored: %+v", list)
	}
}
