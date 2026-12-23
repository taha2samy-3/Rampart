package main

import (
	"os"
	"testing"

	"rampart/internal/parsertest"
)

// No parser is compiled in: the tests install the default manifests the way a deployment does, from a directory.
func TestMain(m *testing.M) {
	if os.Getenv("RAMPART_TEST_RUN_MAIN") != "" { // a test runs the command itself (mcp_test.go)
		main()
		return
	}
	parsertest.SetEnv()
	os.Exit(m.Run())
}
