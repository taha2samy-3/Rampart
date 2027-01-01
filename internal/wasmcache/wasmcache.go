// Package wasmcache keeps the native code of the WebAssembly parsers between reports (docs/16 D211).
//
// wazero's own CompilationCache counts its users: when the last CompiledModule of a module is closed, the code goes with
// it. A host that compiles, runs and closes for each report therefore compiled every parser again for every report,
// two to four seconds of CPU each time. This cache holds one reference to each of the last modules used.
package wasmcache

import (
	"container/list"
	"context"
	"crypto/sha256"
	"sync"

	"github.com/tetratelabs/wazero"
)

// Cache holds the compiled code of at most max modules, the most recently used ones. One module is about 25 MB. All its
// runtimes must have the same configuration but for their memory limit: wazero compiles others separately.
type Cache struct {
	max   int
	cache wazero.CompilationCache

	mu   sync.Mutex
	held map[[sha256.Size]byte]*list.Element
	used *list.List // of *entry, the latest first
}

type entry struct {
	key    [sha256.Size]byte
	module wazero.CompiledModule
}

// New returns a cache of at most max modules.
func New(max int) *Cache {
	return &Cache{max: max, cache: wazero.NewCompilationCache(), held: map[[sha256.Size]byte]*list.Element{}, used: list.New()}
}

// Config makes the runtimes of a configuration share the compiled code.
func (c *Cache) Config(cfg wazero.RuntimeConfig) wazero.RuntimeConfig {
	return cfg.WithCompilationCache(c.cache)
}

// Compile compiles a module for rt, a runtime made with Config, or takes its code from the cache. The caller closes the
// module it gets, as with rt.CompileModule; the cache's own reference stays.
func (c *Cache) Compile(ctx context.Context, rt wazero.Runtime, code []byte) (wazero.CompiledModule, error) {
	compiled, err := rt.CompileModule(ctx, code)
	if err != nil {
		return nil, err
	}
	key := keyOf(code)
	if c.touch(key) {
		return compiled, nil
	}
	mine, err := rt.CompileModule(ctx, code) // the code is there now: this only counts one more user of it
	if err != nil {
		return compiled, nil // the report can be read; the next one compiles again
	}
	c.hold(ctx, key, mine)
	return compiled, nil
}

func keyOf(code []byte) [sha256.Size]byte { return sha256.Sum256(code) }

func (c *Cache) touch(key [sha256.Size]byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.held[key]
	if ok {
		c.used.MoveToFront(e)
	}
	return ok
}

func (c *Cache) hold(ctx context.Context, key [sha256.Size]byte, m wazero.CompiledModule) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.held[key]; ok { // another report of this format came first
		_ = m.Close(ctx)
		return
	}
	c.held[key] = c.used.PushFront(&entry{key, m})
	for c.used.Len() > c.max {
		old := c.used.Remove(c.used.Back()).(*entry)
		delete(c.held, old.key)
		_ = old.module.Close(ctx) // a report being read with it holds a reference of its own
	}
}
