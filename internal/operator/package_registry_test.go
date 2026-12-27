package operator_test

import (
	"context"
	"strings"
	"testing"

	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/operator"
)

// A private registry's Secret is read from its own namespace and kept per slot; a cluster registry may not name one.
func TestPackageRegistry_CredentialsSynced(t *testing.T) {
	ctx := context.Background()
	store := apply.NewMemoryConfigStore()
	secrets := ttSecretProv{
		"acme-ns/npm-basic/username": []byte("ci\n"),
		"acme-ns/npm-basic/password": []byte("s3cret\n"),
		"acme-ns/npm-token/token":    []byte("tok"),
		"acme-ns/half/username":      []byte("ci"),
		"acme-ns/custom/apiKey":      []byte("k"),
	}
	saved := ttSecretStore{}
	op := operator.NewOperator(store, secrets, saved, nil)
	tenant, err := op.ReconcileTenant(ctx, &operator.TenantCR{Metadata: operator.Metadata{Name: "acme"},
		Spec: operator.TenantSpec{DisplayName: "Acme", Namespaces: []string{"acme-ns"}}})
	if err != nil || tenant.GetCondition("Ready").Status != "True" {
		t.Fatalf("tenant: %v %+v", err, tenant)
	}
	tn, _ := store.GetTenantByNamespace(ctx, "acme-ns")
	slot := func(name, s string) (string, bool) {
		v, ok := saved[tn.ID.String()+":"+domain.PackageRegistrySecretStorageKey("acme-ns", name, s)]
		return string(v), ok
	}
	reg := func(name string, ref map[string]any) *operator.PolicyStatus {
		t.Helper()
		st, err := op.ReconcilePackageRegistry(ctx, &operator.PolicyCR{Metadata: operator.Metadata{Name: name, Namespace: "acme-ns", Generation: 1},
			Spec: map[string]any{"ecosystem": "npm", "url": "https://npm.acme.internal", "internal": true, "packages": []any{"@acme/*"}, "credentialsSecretRef": ref}})
		if err != nil {
			t.Fatal(err)
		}
		return st
	}

	if st := reg("basic", map[string]any{"name": "npm-basic"}); st.GetCondition("Ready").Status != "True" {
		t.Fatalf("basic: %+v", st.Conditions)
	}
	if u, _ := slot("basic", "username"); u != "ci" {
		t.Fatalf("username %q (trailing newline must be trimmed)", u)
	}
	if p, _ := slot("basic", "password"); p != "s3cret" {
		t.Fatalf("password %q", p)
	}
	if tok, ok := slot("basic", "token"); !ok || tok != "" {
		t.Fatalf("unused token slot must be written empty, got %q %v", tok, ok)
	}

	if st := reg("tok", map[string]any{"name": "npm-token"}); st.GetCondition("Ready").Status != "True" {
		t.Fatalf("token: %+v", st.Conditions)
	}
	if tok, _ := slot("tok", "token"); tok != "tok" {
		t.Fatalf("token %q", tok)
	}
	if st := reg("custom", map[string]any{"name": "custom", "key": "apiKey"}); st.GetCondition("Ready").Status != "True" {
		t.Fatalf("custom key: %+v", st.Conditions)
	}
	if tok, _ := slot("custom", "token"); tok != "k" {
		t.Fatalf("custom key token %q", tok)
	}

	for name, want := range map[string]string{"half": "username but no password", "missing": "neither username"} {
		st := reg(name, map[string]any{"name": name})
		if r := st.GetCondition("Ready"); r.Status != "False" || !strings.Contains(r.Message, want) {
			t.Fatalf("%s: want Ready=False with %q, got %+v", name, want, r)
		}
		if strings.Contains(st.GetCondition("Ready").Message, "s3cret") {
			t.Fatal("a secret value reached the status")
		}
	}

	st, err := op.ReconcileClusterPackageRegistry(ctx, &operator.PolicyCR{Metadata: operator.Metadata{Name: "corp", Generation: 1},
		Spec: map[string]any{"ecosystem": "maven", "url": "https://repo.acme", "credentialsSecretRef": map[string]any{"name": "x"}}})
	if err != nil {
		t.Fatal(err)
	}
	if r := st.GetCondition("Ready"); r.Status != "False" || !strings.Contains(r.Message, "ClusterPackageRegistry") {
		t.Fatalf("cluster registry with a Secret must be refused, got %+v", r)
	}

	for eco, wantURL := range map[string]string{
		"github":     "https://api.github.com",
		"wolfi":      "https://packages.wolfi.dev/os",
		"chainguard": "https://packages.cgr.dev/os",
	} {
		sp, err := domain.ParseClusterPackageRegistrySpec([]byte(`{"ecosystem":"` + eco + `"}`))
		if err != nil || sp.URL != wantURL {
			t.Fatalf("ParseClusterPackageRegistrySpec(%s): %+v %v, want URL %q", eco, sp, err, wantURL)
		}
		st, err := op.ReconcileClusterPackageRegistry(ctx, &operator.PolicyCR{
			Metadata: operator.Metadata{Name: eco + "-public", Generation: 1},
			Spec:     map[string]any{"ecosystem": eco},
		})
		if err != nil || st.GetCondition("Ready").Status != "True" {
			t.Fatalf("cluster %s registry: %v %+v", eco, err, st.Conditions)
		}
	}
}
