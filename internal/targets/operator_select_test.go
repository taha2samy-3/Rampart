package targets

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"rampart/internal/config"
)

// D3 safety: on a developer machine the operator must never pick up ~/.kube/config or $KUBECONFIG.
// Starting `rampart -target=all` next to a kubeconfig that points at a production cluster must not
// start reconciling that cluster.
func TestOperatorIgnoresImplicitKubeconfigs(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".kube"), 0o700); err != nil {
		t.Fatal(err)
	}
	kc := `apiVersion: v1
kind: Config
current-context: prod
clusters: [{name: prod, cluster: {server: "https://prod.invalid"}}]
contexts: [{name: prod, context: {cluster: prod, user: u}}]
users: [{name: u, user: {token: x}}]
`
	for _, p := range []string{filepath.Join(home, ".kube", "config"), filepath.Join(home, "other")} {
		if err := os.WriteFile(p, []byte(kc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("KUBECONFIG", filepath.Join(home, "other"))
	t.Setenv("KUBERNETES_SERVICE_HOST", "")

	cfg := config.DefaultConfig() // operator.mode = auto
	r := NewRunner(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if rc, _, err := r.operatorRESTConfig(); rc != nil || err != nil {
		t.Fatalf("auto mode must not use an implicit kubeconfig, got %v %v", rc, err)
	}

	// an explicit kubeconfig is honoured
	cfg.Operator.Kubeconfig = filepath.Join(home, "other")
	rc, src, err := r.operatorRESTConfig()
	if err != nil || rc == nil || rc.Host != "https://prod.invalid" || src == "" {
		t.Fatalf("explicit kubeconfig: %v %q %v", rc, src, err)
	}
}

// D206: every pod has KUBERNETES_SERVICE_HOST, also one with no ServiceAccount token (operator.enabled=false in the
// chart). auto carries on without the operator there; it used to end the process.
func TestOperatorWithoutAServiceAccountToken(t *testing.T) {
	if _, err := os.Stat("/var/run/secrets/kubernetes.io/serviceaccount/token"); err == nil {
		t.Skip("this machine has a ServiceAccount token")
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	for _, tc := range []struct {
		mode    string
		wantErr string
	}{{"auto", ""}, {"off", ""}, {"on", "no ServiceAccount token is mounted"}} {
		t.Run(tc.mode, func(t *testing.T) {
			cfg := config.DefaultConfig()
			cfg.Operator.Mode = tc.mode
			err := NewRunner(cfg, logger).startOperator(context.Background(), nil, nil, make(chan error, 1))
			if tc.wantErr == "" && err != nil {
				t.Fatalf("mode %s must carry on without a token, got %v", tc.mode, err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("mode %s: got %v, want an error with %q", tc.mode, err, tc.wantErr)
			}
		})
	}

	t.Run("an explicit kubeconfig is used instead", func(t *testing.T) {
		kc := filepath.Join(t.TempDir(), "config")
		if err := os.WriteFile(kc, []byte(`{apiVersion: v1, kind: Config, current-context: c, clusters: [{name: c, cluster: {server: "https://named.invalid"}}], contexts: [{name: c, context: {cluster: c, user: u}}], users: [{name: u, user: {token: x}}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := config.DefaultConfig()
		cfg.Operator.Kubeconfig = kc
		rc, _, err := NewRunner(cfg, logger).operatorRESTConfig()
		if err != nil || rc == nil || rc.Host != "https://named.invalid" {
			t.Fatalf("got %v %v", rc, err)
		}
	})

	t.Run("another failure to read the cluster configuration still ends the start", func(t *testing.T) {
		t.Setenv("KUBERNETES_SERVICE_PORT", "")
		err := NewRunner(config.DefaultConfig(), logger).startOperator(context.Background(), nil, nil, make(chan error, 1))
		if err == nil || !strings.Contains(err.Error(), "in-cluster") {
			t.Fatalf("got %v, want the in-cluster error", err)
		}
	})
}
