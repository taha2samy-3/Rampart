package lua

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"strings"
	"time"

	lua "github.com/yuin/gopher-lua"
	"gopkg.in/yaml.v3"

	"rampart/internal/domain"
	"rampart/internal/integrations"
)

var (
	ErrInvalidScript = errors.New("lua: invalid parser script")
	ErrExecution     = errors.New("lua: script execution error")
)

func init() {
	integrations.LuaParserLoader = func(name string, raw []byte) (integrations.ParserContract, error) {
		p, err := NewLuaParserFromSpec(name, raw)
		if err != nil {
			return nil, err // not a typed nil inside a non-nil interface
		}
		return p, nil
	}
}

// LuaParserSpec defines the configuration for a Lua-based parser.
type LuaParserSpec struct {
	Name        string            `yaml:"name"`
	Version     string            `yaml:"version"`
	Family      string            `yaml:"family"`
	Category    string            `yaml:"category"`
	Description string            `yaml:"description"`
	Script      string            `yaml:"script"`
	Detect      domain.DetectSpec `yaml:"detect"`
	Limits      struct {
		MaxMemoryMB    int `yaml:"maxMemoryMB"`
		TimeoutSeconds int `yaml:"timeoutSeconds"`
	} `yaml:"limits"`
}

// LuaParser implements integrations.ParserContract using gopher-lua.
type LuaParser struct {
	spec LuaParserSpec
	desc integrations.Descriptor
}

// NewLuaParserFromSpec creates a new LuaParser from raw YAML or JSON.
func NewLuaParserFromSpec(name string, raw []byte) (*LuaParser, error) {
	var manifest struct {
		Metadata struct {
			Name string `yaml:"name" json:"name"`
		} `yaml:"metadata" json:"metadata"`
		Spec LuaParserSpec `yaml:"spec" json:"spec"`
	}

	// Try YAML first (which is a superset of JSON)
	if err := yaml.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidScript, err)
	}

	spec := manifest.Spec
	if spec.Name == "" {
		spec.Name = manifest.Metadata.Name
	}
	if spec.Name == "" {
		spec.Name = name
	}
	if spec.Script == "" {
		return nil, fmt.Errorf("%w: script is required", ErrInvalidScript)
	}

	desc := integrations.Descriptor{
		ID:           "lua:" + spec.Name,
		Name:         spec.Name + " (Lua)",
		Kind:         integrations.KindParser,
		Category:     spec.Category,
		Version:      spec.Version,
		SupportLevel: integrations.SupportCommunity,
		Description:  spec.Description,
	}

	return &LuaParser{
		spec: spec,
		desc: desc,
	}, nil
}

func (p *LuaParser) Descriptor() integrations.Descriptor {
	return p.desc
}

func (p *LuaParser) Detect(head []byte, filename string, contentType string) int {
	return p.spec.Detect.Score(head, filename, contentType)
}

func (p *LuaParser) Parse(ctx context.Context, r io.Reader, pc domain.ParseContext) iter.Seq2[domain.RawFinding, error] {
	return func(yield func(domain.RawFinding, error) bool) {
		L := lua.NewState(lua.Options{
			SkipOpenLibs: true, // no os, io, debug, package, channel or coroutine library
		})
		defer L.Close()

		ctx, guard := startWatch(ctx, time.Duration(p.spec.Limits.TimeoutSeconds)*time.Second, p.spec.Limits.MaxMemoryMB)
		defer guard.close()
		L.SetContext(ctx)

		// The base library also holds functions that open files of the host and load code: closeBase takes them away.
		for _, lib := range []struct {
			name string
			fn   lua.LGFunction
		}{
			{lua.BaseLibName, lua.OpenBase},
			{lua.TabLibName, lua.OpenTable},
			{lua.StringLibName, lua.OpenString},
			{lua.MathLibName, lua.OpenMath},
		} {
			L.Push(L.NewFunction(lib.fn))
			L.Push(lua.LString(lib.name))
			L.Call(1, 0)
		}
		closeBase(L)
		boundRepeat(L)

		// Register json library (json.decode, json.encode)
		jsonMod := L.NewTable()
		L.SetField(jsonMod, "decode", L.NewFunction(luaJSONDecode))
		L.SetField(jsonMod, "encode", L.NewFunction(luaJSONEncode))
		L.SetGlobal("json", jsonMod)

		// Read the entire report stream into memory with a hard byte limit and context checks.
		maxInput := int64(maxLuaInputBytes)
		if p.spec.Limits.MaxMemoryMB > 0 {
			if capByMem := int64(p.spec.Limits.MaxMemoryMB) << 20; capByMem < maxInput {
				maxInput = capByMem
			}
		}
		var data strings.Builder // its text is the script's input, without a second copy
		if _, err := io.Copy(&data, io.LimitReader(&ctxReader{ctx: ctx, r: r}, maxInput+1)); err != nil {
			if ctx.Err() != nil {
				yield(domain.RawFinding{}, stopped(ctx, err))
				return
			}
			yield(domain.RawFinding{}, fmt.Errorf("lua parser read input: %w", err))
			return
		}
		if int64(data.Len()) > maxInput {
			yield(domain.RawFinding{}, fmt.Errorf("%w: input exceeds limit of %d bytes", ErrExecution, maxInput))
			return
		}

		ended, emitted := false, 0
		emitFn := L.NewFunction(func(L *lua.LState) int {
			if ended {
				return 0
			}
			tbl := L.OptTable(1, nil)
			if tbl == nil {
				return 0
			}

			emitted++
			rf, err := p.finding(ctx, tbl)
			if err != nil {
				bad := domain.RecordError{Where: fmt.Sprintf("finding %d of the script", emitted), Message: err.Error()}
				if pc.RecordError != nil {
					pc.RecordError(bad)
					return 0
				}
				err = &bad // nobody collects them, so the first one ends the reading
			}
			guard.pause()
			more := yield(rf, err) && err == nil
			guard.resume()
			if !more {
				ended = true
				L.RaiseError("iteration aborted")
			}
			return 0
		})

		// scanner(family, version) names a tool whose results the report holds, also when it found nothing (D226, D286). Both can be left out.
		scannerFn := L.NewFunction(func(L *lua.LState) int {
			if family := first(lua.LVAsString(L.Get(1)), p.spec.Family); family != "" && pc.Scanner != nil {
				pc.Scanner(family, lua.LVAsString(L.Get(2)))
			}
			return 0
		})

		// Compile and run the Lua script
		if err := L.DoString(p.spec.Script); err != nil {
			if !ended {
				yield(domain.RawFinding{}, stopped(ctx, err))
			}
			return
		}

		// Call the entrypoint function `parse(input, emit, scanner)`
		parseFn := L.GetGlobal("parse")
		if parseFn.Type() != lua.LTFunction {
			yield(domain.RawFinding{}, fmt.Errorf("%w: missing 'parse' function", ErrInvalidScript))
			return
		}

		L.Push(parseFn)
		L.Push(lua.LString(data.String()))
		L.Push(emitFn)
		L.Push(scannerFn)

		if err := L.PCall(3, 0, nil); err != nil {
			if !ended {
				yield(domain.RawFinding{}, stopped(ctx, fmt.Errorf("runtime error: %v", err)))
			}
		}
	}
}

// baseAllowed is what a script keeps of Lua's base library. It is a list of what is allowed, so a function that a later version of the
// interpreter adds stays out until somebody adds it here. Left out: dofile, loadfile, require and module read files of the server;
// load and loadstring run code that is not in the reviewed script; getfenv, setfenv and newproxy; collectgarbage and _printregs act on the
// whole server.
var baseAllowed = map[string]bool{
	"_G": true, "_VERSION": true, "assert": true, "error": true, "getmetatable": true, "ipairs": true, "next": true, "pairs": true, "pcall": true,
	"rawequal": true, "rawget": true, "rawset": true, "select": true, "setmetatable": true, "tonumber": true, "tostring": true, "type": true,
	"unpack": true, "xpcall": true,
	lua.TabLibName: true, lua.StringLibName: true, lua.MathLibName: true,
}

// closeBase removes every global that is not allowed. print stays callable and does nothing: it would write what the report says to the
// server's log.
func closeBase(L *lua.LState) {
	var drop []lua.LValue
	L.G.Global.ForEach(func(k, _ lua.LValue) {
		if !baseAllowed[k.String()] {
			drop = append(drop, k)
		}
	})
	for _, k := range drop {
		L.G.Global.RawSet(k, lua.LNil)
	}
	L.SetGlobal("print", L.NewFunction(func(*lua.LState) int { return 0 }))
}

func luaJSONDecode(L *lua.LState) int {
	str := L.CheckString(1)
	var val any
	if err := json.Unmarshal([]byte(str), &val); err != nil {
		L.Push(lua.LNil)
		L.Push(lua.LString(err.Error()))
		return 2
	}
	L.Push(goToLua(L, val))
	return 1
}

const maxLuaInputBytes = 128 << 20

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (cr *ctxReader) Read(p []byte) (int, error) {
	if err := cr.ctx.Err(); err != nil {
		return 0, err
	}
	return cr.r.Read(p)
}

func luaJSONEncode(L *lua.LState) int {
	val := L.CheckAny(1)
	var data []byte
	ctx := L.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	goVal, err := luaToGoCtx(ctx, val)
	if err == nil {
		data, err = json.Marshal(goVal)
	}
	if err != nil {
		L.Push(lua.LNil)
		L.Push(lua.LString(err.Error()))
		return 2
	}
	L.Push(lua.LString(string(data)))
	return 1
}

func goToLua(L *lua.LState, val any) lua.LValue {
	switch v := val.(type) {
	case nil:
		return lua.LNil
	case bool:
		return lua.LBool(v)
	case float64:
		return lua.LNumber(v)
	case string:
		return lua.LString(v)
	case []any:
		tbl := L.NewTable()
		for i, item := range v {
			tbl.RawSetInt(i+1, goToLua(L, item))
		}
		return tbl
	case map[string]any:
		tbl := L.NewTable()
		for k, item := range v {
			tbl.RawSetString(k, goToLua(L, item))
		}
		return tbl
	default:
		return lua.LString(fmt.Sprintf("%v", v))
	}
}
