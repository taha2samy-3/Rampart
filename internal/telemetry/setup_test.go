package telemetry_test

import (
	"context"
	"sync"
	"testing"

	"rampart/internal/telemetry"
)

var (
	sharedOnce     sync.Once
	sharedProvider *telemetry.Provider
	sharedErr      error
)

// provider installs the telemetry once for the test binary. The package-level instruments use OpenTelemetry's global meter,
// which delegates to the first provider installed only: a second Setup in the same process would export none of them.
func provider(t *testing.T) *telemetry.Provider {
	t.Helper()
	sharedOnce.Do(func() {
		sharedProvider, sharedErr = telemetry.Setup(context.Background(), telemetry.Config{Version: "test", Target: "all"})
	})
	if sharedErr != nil {
		t.Fatal(sharedErr)
	}
	return sharedProvider
}
