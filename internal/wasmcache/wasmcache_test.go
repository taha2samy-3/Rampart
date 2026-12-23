package wasmcache

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"
)

// module is a valid module that exports one function, with n in its body so that each n is another module.
func module(n byte) []byte {
	return []byte{
		0, 'a', 's', 'm', 1, 0, 0, 0,
		1, 5, 1, 0x60, 0, 1, 0x7f, // type: () -> i32
		3, 2, 1, 0, // function 0 has type 0
		7, 5, 1, 1, 'f', 0, 0, // export "f"
		10, 6, 1, 4, 0, 0x41, n & 0x3f, 0x0b, // i32.const n
	}
}

// run compiles, calls f and closes, as the hosts do for one report.
func run(t *testing.T, c *Cache, code []byte) uint64 {
	t.Helper()
	ctx := context.Background()
	rt := wazero.NewRuntimeWithConfig(ctx, c.Config(wazero.NewRuntimeConfig()))
	defer func() { _ = rt.Close(ctx) }()
	m, err := c.Compile(ctx, rt, code)
	if err != nil {
		t.Error(err)
		return 0
	}
	defer func() { _ = m.Close(ctx) }()
	inst, err := rt.InstantiateModule(ctx, m, wazero.NewModuleConfig())
	if err != nil {
		t.Error(err)
		return 0
	}
	res, err := inst.ExportedFunction("f").Call(ctx)
	if err != nil {
		t.Error(err)
		return 0
	}
	return res[0]
}

func TestTheLastModulesUsedAreHeld(t *testing.T) {
	c := New(2)
	for _, n := range []byte{1, 2, 1, 3, 1} { // 2 is the least recently used when 3 comes
		if got := run(t, c, module(n)); got != uint64(n) {
			t.Fatalf("module %d answered %d", n, got)
		}
	}
	if len(c.held) != 2 || c.used.Len() != 2 {
		t.Fatalf("%d held, %d in the list", len(c.held), c.used.Len())
	}
	order := []uint64{}
	for e := c.used.Front(); e != nil; e = e.Next() {
		m := e.Value.(*entry)
		for n := byte(1); n <= 3; n++ {
			ctx := context.Background()
			rt := wazero.NewRuntimeWithConfig(ctx, c.Config(wazero.NewRuntimeConfig()))
			if got, _ := rt.CompileModule(ctx, module(n)); got != nil && c.held[m.key] == e && keyOf(module(n)) == m.key {
				order = append(order, uint64(n))
			}
			_ = rt.Close(ctx)
		}
	}
	if len(order) != 2 || order[0] != 1 || order[1] != 3 {
		t.Fatalf("held, latest first: %v, want [1 3]", order)
	}
	if got := run(t, c, module(2)); got != 2 {
		t.Fatalf("a module that was dropped answered %d", got)
	}
}

func TestReportsReadAtTheSameTime(t *testing.T) {
	c := New(2) // fewer than the modules in use, so code is dropped while others run
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			n := byte(i % 5)
			if got := run(t, c, module(n)); got != uint64(n) {
				t.Errorf("module %d answered %d", n, got)
			}
		})
	}
	wg.Wait()
	if len(c.held) != 2 || c.used.Len() != 2 {
		t.Fatalf("%d held, %d in the list", len(c.held), c.used.Len())
	}
}

func TestAModuleThatDoesNotCompileIsNotHeld(t *testing.T) {
	c := New(2)
	ctx := context.Background()
	rt := wazero.NewRuntimeWithConfig(ctx, c.Config(wazero.NewRuntimeConfig()))
	defer func() { _ = rt.Close(ctx) }()
	if _, err := c.Compile(ctx, rt, []byte("not wasm")); err == nil || len(c.held) != 0 {
		t.Fatalf("err %v, %d held", err, len(c.held))
	}
}

// The second report of a format does not wait for the compiler. Needs a real parser: RAMPART_WASM_DIR.
func TestTheSecondReportDoesNotCompile(t *testing.T) {
	code, err := os.ReadFile(filepath.Join(os.Getenv("RAMPART_WASM_DIR"), "sarif", "parser.wasm"))
	if err != nil {
		t.Skip("no parser modules: set RAMPART_WASM_DIR")
	}
	c, ctx := New(1), context.Background()
	compile := func() time.Duration {
		rt := wazero.NewRuntimeWithConfig(ctx, c.Config(wazero.NewRuntimeConfig()))
		defer func() { _ = rt.Close(ctx) }()
		start := time.Now()
		m, err := c.Compile(ctx, rt, code)
		if err != nil {
			t.Fatal(err)
		}
		d := time.Since(start)
		_ = m.Close(ctx)
		return d
	}
	first, second := compile(), compile()
	t.Logf("first %v, second %v", first, second)
	if second > first/3 {
		t.Errorf("the second report took %v, the first %v: the code was not kept", second, first)
	}
}
