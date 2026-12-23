package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rampart/internal/config"
)

func TestServerDrainDelay(t *testing.T) {
	load := func(yaml string) (*config.Config, error) {
		p := filepath.Join(t.TempDir(), "rampart.yaml")
		if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("RAMPART_CONFIG_FILE", p)
		cfg, err := config.Load(nil)
		if err != nil {
			return nil, err
		}
		return cfg, cfg.Validate()
	}
	cfg, err := load("server: {publicUrl: \"https://a.example\"}\n")
	if err != nil || cfg.Server.DrainDelay != 0 {
		t.Fatalf("default: %v, %v; want no delay", cfg, err)
	}
	if cfg, err = load("server: {drainDelay: 3s}\n"); err != nil || cfg.Server.DrainDelay != 3*time.Second {
		t.Fatalf("file: %v, %v; want 3s", cfg, err)
	}
	for _, bad := range []string{"16s", "-1s"} { // more would run into Kubernetes' grace period of 30 s
		if _, err := load("server: {drainDelay: " + bad + "}\n"); err == nil || !strings.Contains(err.Error(), "server.drainDelay") {
			t.Errorf("%s: got %v, want a refusal that names server.drainDelay", bad, err)
		}
	}
	t.Setenv("RAMPART_SERVER_DRAIN_DELAY", "5s")
	if cfg, err = load("server: {drainDelay: 3s}\n"); err != nil || cfg.Server.DrainDelay != 5*time.Second {
		t.Fatalf("environment: %v, %v; want 5s", cfg, err)
	}
}
