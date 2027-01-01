// Command openapi-schemas writes the response schemas of internal/query/openapi.json from the Go types the handlers
// send (G6, D209), so a schema cannot say something the server does not.
//
// It type-checks internal/query, internal/auth and internal/ingest, finds each registered /api/v1 route's handler, and
// in it (and in the functions of those packages it hands its ResponseWriter to) every JSON write with a 2xx status. A
// named type becomes a component schema; a map literal becomes an object with the literal's keys. Hand-written schemas
// are left alone; those it writes carry "x-schema-from" and are rewritten each time.
//
//	go run ./hack/openapi-schemas          # write
//	go run ./hack/openapi-schemas -check   # exit 1 when the file is not what the code gives
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
)

const (
	specPath = "internal/query/openapi.json"
	// httpjson writes every body of the API. A handler that encodes by itself is not read: it could send null for a list
	// the document says is there (D210).
	httpjson = "rampart/internal/httpjson"
)

type pkg struct {
	ImportPath, Dir, Export string
	GoFiles                 []string
	info                    *types.Info
	funcs                   map[types.Object]*ast.FuncDecl
	files                   []*ast.File
}

func main() {
	check := flag.Bool("check", false, "exit 1 when the file is not up to date")
	flag.Parse()
	if err := run(specPath, *check, "rampart/internal/query", "rampart/internal/auth", "rampart/internal/ingest"); err != nil {
		fmt.Fprintln(os.Stderr, "openapi-schemas:", err)
		os.Exit(1)
	}
}

// run brings the document at path up to date with what the packages send, or with check only compares.
func run(path string, check bool, packages ...string) error {
	pkgs, err := load(packages...)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var spec map[string]any
	if err := json.Unmarshal(raw, &spec); err != nil {
		return err
	}
	components := spec["components"].(map[string]any)["schemas"].(map[string]any)
	for name, s := range components { // rewritten below when something still uses them
		if _, ours := s.(map[string]any)["x-schema-from"]; ours {
			delete(components, name)
		}
	}
	for _, item := range spec["paths"].(map[string]any) {
		for _, op := range item.(map[string]any) {
			if op, ok := op.(map[string]any); ok && op["x-schema-from"] != nil {
				forget(op)
			}
		}
	}
	byName := map[string]source{}
	for _, p := range pkgs {
		for o, fd := range p.funcs {
			byName[fullName(o)] = source{p, fd}
		}
	}
	b := &builder{funcs: byName, components: components, names: map[string]string{}, objs: map[string]types.Object{}}
	unread := []string{}
	for _, p := range pkgs {
		routes := p.routes()
		order := make([]string, 0, len(routes))
		for route := range routes {
			order = append(order, route)
		}
		sort.Strings(order) // the component names must not depend on the order of a map
		for _, route := range order {
			handler := routes[route]
			method, url, _ := strings.Cut(route, " ")
			item, _ := spec["paths"].(map[string]any)[url].(map[string]any)
			op, _ := item[strings.ToLower(method)].(map[string]any)
			if op == nil {
				continue // the Go test reports a route that is not documented
			}
			schemas := b.responses(handler)
			documented, _ := op["responses"].(map[string]any)
			for _, known := range []bool{true, false} { // the documented statuses decide whether the others are added
				for code, schema := range schemas {
					if (documented[code] != nil) == known {
						put(op, code, schema, handler.Name())
					}
				}
			}
		}
	}
	out, err := encode(spec, raw)
	if err != nil {
		return err
	}
	for url, item := range spec["paths"].(map[string]any) {
		for method, op := range item.(map[string]any) {
			if op, ok := op.(map[string]any); ok && generic(op) {
				unread = append(unread, strings.ToUpper(method)+" "+url)
			}
		}
	}
	sort.Strings(unread)
	fmt.Printf("%d component schemas\n", len(components))
	if len(unread) > 0 {
		return fmt.Errorf("these operations document a JSON response that the code does not show the type of; send a typed value, or document what they really answer (a file, no body): %s", strings.Join(unread, ", "))
	}
	if check {
		if !bytes.Equal(out, raw) {
			return fmt.Errorf("%s is not what the code gives: run go run ./hack/openapi-schemas", path)
		}
		return nil
	}
	return os.WriteFile(path, out, 0o644)
}

// encode writes the document with the keys of each object in the order the file has them, and new keys after them in
// alphabetical order, so a change of one schema is a change of its lines only.
func encode(v any, old []byte) ([]byte, error) {
	order := map[string][]string{}
	if err := keyOrder(json.NewDecoder(bytes.NewReader(old)), "", order); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := write(&buf, v, "", "", order); err != nil {
		return nil, err
	}
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

func keyOrder(dec *json.Decoder, path string, order map[string][]string) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	switch t {
	case json.Delim('{'):
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return err
			}
			order[path] = append(order[path], k.(string))
			if err := keyOrder(dec, path+"\x00"+k.(string), order); err != nil {
				return err
			}
		}
		_, err = dec.Token()
	case json.Delim('['):
		for i := 0; dec.More(); i++ {
			if err := keyOrder(dec, fmt.Sprint(path, "\x00", i), order); err != nil {
				return err
			}
		}
		_, err = dec.Token()
	}
	return err
}

func write(buf *bytes.Buffer, v any, path, indent string, order map[string][]string) error {
	in := indent + "  "
	switch v := v.(type) {
	case map[string]any:
		if len(v) == 0 {
			buf.WriteString("{}")
			return nil
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		pos := map[string]int{}
		for i, k := range order[path] {
			pos[k] = i + 1
		}
		sort.Slice(keys, func(i, j int) bool {
			a, b := pos[keys[i]], pos[keys[j]]
			if (a == 0) != (b == 0) {
				return a != 0
			}
			if a != b {
				return a < b
			}
			return keys[i] < keys[j]
		})
		buf.WriteString("{\n")
		for i, k := range keys {
			buf.WriteString(in)
			if err := scalar(buf, k); err != nil {
				return err
			}
			buf.WriteString(": ")
			if err := write(buf, v[k], path+"\x00"+k, in, order); err != nil {
				return err
			}
			if i < len(keys)-1 {
				buf.WriteByte(',')
			}
			buf.WriteByte('\n')
		}
		buf.WriteString(indent + "}")
	case []any:
		if len(v) == 0 {
			buf.WriteString("[]")
			return nil
		}
		buf.WriteString("[\n")
		for i, e := range v {
			buf.WriteString(in)
			if err := write(buf, e, fmt.Sprint(path, "\x00", i), in, order); err != nil {
				return err
			}
			if i < len(v)-1 {
				buf.WriteByte(',')
			}
			buf.WriteByte('\n')
		}
		buf.WriteString(indent + "]")
	default:
		return scalar(buf, v)
	}
	return nil
}

func scalar(buf *bytes.Buffer, v any) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	err := enc.Encode(v)
	buf.Write(bytes.TrimRight(b.Bytes(), "\n"))
	return err
}

// put writes a response schema where the operation has none of its own.
func put(op map[string]any, code string, schema map[string]any, from string) {
	responses, _ := op["responses"].(map[string]any)
	if responses == nil {
		return
	}
	resp, _ := responses[code].(map[string]any)
	if resp == nil {
		if _, ours := op["x-generated"]; !ours {
			if _, ours = op["x-schema-from"]; !ours {
				return // a hand-written operation says which statuses it documents
			}
		}
		resp = map[string]any{"description": "Success"}
		responses[code] = resp
	}
	content, _ := resp["content"].(map[string]any)
	if content == nil {
		content = map[string]any{}
		resp["content"] = content
	}
	media, _ := content["application/json"].(map[string]any)
	old, _ := media["schema"].(map[string]any)
	_, ours := op["x-schema-from"]
	if media != nil && !ours && !bare(old) {
		return // written by hand
	}
	content["application/json"] = map[string]any{"schema": schema}
	delete(op, "x-generated")
	op["x-schema-from"] = from
}

// forget empties the response schemas an earlier run wrote, so one the code no longer shows is reported, not kept.
func forget(op map[string]any) {
	responses, _ := op["responses"].(map[string]any)
	for code, r := range responses {
		content, _ := r.(map[string]any)["content"].(map[string]any)
		if media, ok := content["application/json"].(map[string]any); ok && code[0] == '2' {
			media["schema"] = map[string]any{"type": "object"}
		}
	}
}

// bare is a schema that says nothing but "an object".
func bare(s map[string]any) bool {
	for k := range s {
		if k != "type" && k != "description" {
			return false
		}
	}
	return s["type"] == nil || s["type"] == "object"
}

func generic(op map[string]any) bool {
	responses, _ := op["responses"].(map[string]any)
	for code, r := range responses {
		if code[0] != '2' {
			continue
		}
		content, _ := r.(map[string]any)["content"].(map[string]any)
		for ct, m := range content {
			if s, _ := m.(map[string]any)["schema"].(map[string]any); strings.Contains(ct, "json") && bare(s) {
				return true
			}
		}
	}
	return false
}

// --- the code ---------------------------------------------------------------------------------------------------

// load type-checks the packages from source, and what they import from the build cache's export data.
func load(paths ...string) ([]*pkg, error) {
	cmd := exec.Command("go", append([]string{"list", "-export", "-deps", "-json=ImportPath,Dir,Export,GoFiles"}, paths...)...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	all := map[string]*pkg{}
	for dec := json.NewDecoder(bytes.NewReader(out)); ; {
		p := &pkg{}
		if err := dec.Decode(p); err == io.EOF {
			break
		} else if err != nil {
			return nil, err
		}
		all[p.ImportPath] = p
	}
	fset := token.NewFileSet()
	imp := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		if p := all[path]; p != nil && p.Export != "" {
			return os.Open(p.Export)
		}
		return nil, fmt.Errorf("no export data for %s", path)
	})
	var res []*pkg
	for _, path := range paths {
		p := all[path]
		for _, f := range p.GoFiles {
			file, err := parser.ParseFile(fset, filepath.Join(p.Dir, f), nil, 0)
			if err != nil {
				return nil, err
			}
			p.files = append(p.files, file)
		}
		p.info = &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}}
		if _, err := (&types.Config{Importer: imp}).Check(path, fset, p.files, p.info); err != nil {
			return nil, err
		}
		p.funcs = map[types.Object]*ast.FuncDecl{}
		for _, f := range p.files {
			for _, d := range f.Decls {
				if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
					p.funcs[p.info.Defs[fd.Name]] = fd
				}
			}
		}
		res = append(res, p)
	}
	return res, nil
}

// routes maps "METHOD /api/v1/..." to the function of this package that serves it.
func (p *pkg) routes() map[string]types.Object {
	out := map[string]types.Object{}
	for _, f := range p.files {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 2 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") {
				return true
			}
			tv := p.info.Types[call.Args[0]]
			if tv.Value == nil || tv.Value.Kind() != constant.String || !strings.Contains(constant.StringVal(tv.Value), " /api/v1/") {
				return true
			}
			ast.Inspect(call.Args[1], func(n ast.Node) bool { // a wrapped handler is an argument of its wrapper
				if id, ok := n.(*ast.Ident); ok {
					if o := p.info.Uses[id]; p.funcs[o] != nil && isHandler(o) {
						out[constant.StringVal(tv.Value)] = o
					}
				}
				return true
			})
			return true
		})
	}
	return out
}

func isHandler(o types.Object) bool {
	sig, ok := o.Type().(*types.Signature)
	return ok && sig.Params().Len() == 2 && isWriter(sig.Params().At(0).Type())
}

// source is a function and the package it is read in.
type source struct {
	p  *pkg
	fd *ast.FuncDecl
}

// fullName names a function the same way in the package that declares it and in one that imports it.
func fullName(o types.Object) string {
	if f, ok := o.(*types.Func); ok {
		return f.FullName()
	}
	return ""
}

type builder struct {
	funcs      map[string]source
	components map[string]any
	names      map[string]string       // Go type → component name
	objs       map[string]types.Object // the type each key stands for
}

// responses returns the schema of each 2xx status the handler writes JSON with; several shapes become oneOf.
func (b *builder) responses(handler types.Object) map[string]map[string]any {
	found := map[string][]map[string]any{}
	seen := map[string]bool{}
	var visit func(o types.Object)
	visit = func(o types.Object) {
		if src, ok := b.funcs[fullName(o)]; ok && !seen[fullName(o)] {
			seen[fullName(o)] = true
			p, fd := src.p, src.fd
			status := []int64{200} // of the last WriteHeader, for a handler that encodes by itself
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				callee := calleeOf(p, call)
				name := ""
				if callee != nil {
					name = callee.Name()
				}
				switch {
				case name == "writeJSON" && len(call.Args) == 3:
					for _, code := range statuses(p, fd, call.Args[1]) {
						if code/100 == 2 {
							b.add(found, code, b.value(p, fd, call.Args[2]))
						}
					}
					return true
				case name == "WriteHeader" && len(call.Args) == 1:
					status = statuses(p, fd, call.Args[0])
				case name == "Encode" && len(call.Args) == 2 && callee.Pkg() != nil && callee.Pkg().Path() == httpjson:
					for _, code := range status {
						if code/100 == 2 {
							b.add(found, code, b.value(p, fd, call.Args[1]))
						}
					}
					status = []int64{200}
				case callee != nil && passesWriter(p, call):
					visit(callee)
				}
				return true
			})
		}
	}
	visit(handler)
	out := map[string]map[string]any{}
	for code, schemas := range found {
		if len(schemas) == 1 {
			out[code] = schemas[0]
		} else {
			alts := make([]any, len(schemas))
			for i, s := range schemas {
				alts[i] = s
			}
			out[code] = map[string]any{"oneOf": alts}
		}
	}
	return out
}

func (b *builder) add(found map[string][]map[string]any, code int64, s map[string]any) {
	if len(s) == 0 {
		return // the code does not say
	}
	k := fmt.Sprint(code)
	for _, x := range found[k] {
		if reflect.DeepEqual(x, s) {
			return
		}
	}
	found[k] = append(found[k], s)
}

func calleeOf(p *pkg, call *ast.CallExpr) types.Object {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return p.info.Uses[f]
	case *ast.SelectorExpr:
		return p.info.Uses[f.Sel]
	}
	return nil
}

func constInt(p *pkg, e ast.Expr) (int64, bool) {
	if v := p.info.Types[e].Value; v != nil && v.Kind() == constant.Int {
		return constant.Int64Val(v)
	}
	return 0, false
}

// statuses are the values a status expression can have: its constant, every constant its variable is given, or, for a
// parameter of a function literal kept in a variable, every constant that variable is called with.
func statuses(p *pkg, fd *ast.FuncDecl, e ast.Expr) []int64 {
	if c, ok := constInt(p, e); ok {
		return []int64{c}
	}
	id, ok := e.(*ast.Ident)
	if !ok {
		return nil
	}
	var out []int64
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if as, ok := n.(*ast.AssignStmt); ok && len(as.Lhs) == len(as.Rhs) {
			for i, l := range as.Lhs {
				if f, ok := as.Rhs[i].(*ast.FuncLit); ok {
					if v, ok := l.(*ast.Ident); ok {
						out = append(out, passed(p, fd, p.info.ObjectOf(v), paramIndex(p, f, p.info.Uses[id]))...)
					}
				}
				if x, ok := l.(*ast.Ident); ok && (p.info.Defs[x] == p.info.Uses[id] || p.info.Uses[x] == p.info.Uses[id]) {
					if c, ok := constInt(p, as.Rhs[i]); ok {
						out = append(out, c)
					}
				}
			}
		}
		return true
	})
	return out
}

// paramIndex is the position of a parameter in a function literal, -1 when it is not one of its own.
func paramIndex(p *pkg, f *ast.FuncLit, param types.Object) int {
	i := 0
	for _, field := range f.Type.Params.List {
		for _, name := range field.Names {
			if p.info.Defs[name] == param {
				return i
			}
			i++
		}
	}
	return -1
}

// passed are the constants the calls of a function variable give one of its parameters.
func passed(p *pkg, fd *ast.FuncDecl, fn types.Object, arg int) []int64 {
	var out []int64
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && arg >= 0 && arg < len(call.Args) && fn != nil && calleeOf(p, call) == fn {
			if c, ok := constInt(p, call.Args[arg]); ok && !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
		return true
	})
	return out
}

func isWriter(t types.Type) bool { return t != nil && t.String() == "net/http.ResponseWriter" }

func passesWriter(p *pkg, call *ast.CallExpr) bool {
	return slices.ContainsFunc(call.Args, func(a ast.Expr) bool { return isWriter(p.info.TypeOf(a)) })
}

// value is the schema of an expression: what a map literal holds, else its type.
func (b *builder) value(p *pkg, fd *ast.FuncDecl, e ast.Expr) map[string]any {
	lit, _ := e.(*ast.CompositeLit)
	var added map[string]ast.Expr
	if id, ok := e.(*ast.Ident); ok { // m := map[string]any{...}; m["k"] = v
		obj := p.info.Uses[id]
		added = map[string]ast.Expr{}
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			as, ok := n.(*ast.AssignStmt)
			if !ok || len(as.Lhs) != len(as.Rhs) {
				return true
			}
			for i, l := range as.Lhs {
				switch l := l.(type) {
				case *ast.Ident:
					if p.info.Defs[l] == obj || p.info.Uses[l] == obj {
						if c, ok := as.Rhs[i].(*ast.CompositeLit); ok {
							lit = c
						}
					}
				case *ast.IndexExpr:
					if x, ok := l.X.(*ast.Ident); ok && p.info.Uses[x] == obj {
						if k := p.info.Types[l.Index].Value; k != nil && k.Kind() == constant.String {
							added[constant.StringVal(k)] = as.Rhs[i]
						}
					}
				}
			}
			return true
		})
	}
	t := p.info.TypeOf(e)
	m, isMap := t.Underlying().(*types.Map)
	if !isMap || lit == nil || !isInterface(m.Elem()) {
		return b.schema(t)
	}
	props, required := map[string]any{}, []any{}
	for _, el := range lit.Elts {
		kv := el.(*ast.KeyValueExpr)
		k := p.info.Types[kv.Key].Value
		if k == nil {
			return map[string]any{"type": "object", "additionalProperties": map[string]any{}}
		}
		props[constant.StringVal(k)] = b.value(p, fd, kv.Value)
		required = append(required, constant.StringVal(k))
	}
	for k, v := range added {
		if _, ok := props[k]; !ok {
			props[k] = b.value(p, fd, v)
		}
	}
	out := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		sort.Slice(required, func(i, j int) bool { return required[i].(string) < required[j].(string) })
		out["required"] = required
	}
	return out
}

func isInterface(t types.Type) bool { _, ok := t.Underlying().(*types.Interface); return ok }

func (b *builder) schema(t types.Type) map[string]any {
	t = types.Unalias(t)
	switch t.String() {
	case "time.Time":
		return map[string]any{"type": "string", "format": "date-time"}
	case "github.com/google/uuid.UUID":
		return map[string]any{"type": "string", "format": "uuid"}
	case "encoding/json.RawMessage":
		return map[string]any{}
	case "time.Duration":
		return map[string]any{"type": "integer", "description": "nanoseconds"}
	}
	if n, ok := t.(*types.Named); ok {
		if marshals(n) {
			return map[string]any{} // it writes itself; the type does not say what
		}
		if st, ok := n.Underlying().(*types.Struct); ok {
			return b.component(n, st)
		}
	}
	switch u := t.Underlying().(type) {
	case *types.Pointer:
		return nullable(b.schema(u.Elem()))
	case *types.Struct:
		return b.object(u)
	case *types.Slice:
		if e, ok := u.Elem().Underlying().(*types.Basic); ok && e.Kind() == types.Byte {
			return nullable(map[string]any{"type": "string", "format": "byte"})
		}
		return map[string]any{"type": "array", "items": b.schema(u.Elem())} // [] when nil (httpjson)
	case *types.Array:
		return map[string]any{"type": "array", "items": b.schema(u.Elem())}
	case *types.Map:
		return map[string]any{"type": "object", "additionalProperties": b.schema(u.Elem())}
	case *types.Basic:
		switch {
		case u.Info()&types.IsBoolean != 0:
			return map[string]any{"type": "boolean"}
		case u.Info()&types.IsInteger != 0:
			return map[string]any{"type": "integer"}
		case u.Info()&types.IsNumeric != 0:
			return map[string]any{"type": "number"}
		case u.Info()&types.IsString != 0:
			return map[string]any{"type": "string"}
		}
	}
	return map[string]any{}
}

func marshals(n *types.Named) bool {
	ms := types.NewMethodSet(types.NewPointer(n))
	return ms.Lookup(nil, "MarshalJSON") != nil || ms.Lookup(nil, "MarshalText") != nil
}

// nullable is how OpenAPI 3.0 says "or null".
func nullable(s map[string]any) map[string]any {
	if s["$ref"] != nil {
		return map[string]any{"allOf": []any{s}, "nullable": true}
	}
	if s["type"] == nil {
		return s // anything, null included
	}
	s["nullable"] = true
	return s
}

func (b *builder) component(n *types.Named, st *types.Struct) map[string]any {
	key := types.TypeString(n, nil)
	if n.Obj().Parent() != n.Obj().Pkg().Scope() {
		for b.objs[key] != nil && b.objs[key] != n.Obj() { // two functions each declare a type of this name
			key += "'"
		}
	}
	b.objs[key] = n.Obj()
	name, ok := b.names[key]
	if !ok {
		name = n.Obj().Name()
		name = strings.ToUpper(name[:1]) + name[1:]
		if n.TypeArgs().Len() > 0 {
			for i := range n.TypeArgs().Len() {
				if a, ok := types.Unalias(n.TypeArgs().At(i)).(*types.Named); ok {
					name += a.Obj().Name()
				}
			}
		}
		if _, taken := b.components[name]; taken { // a hand-written schema, or another package's type of that name
			p := n.Obj().Pkg().Name()
			name = strings.ToUpper(p[:1]) + p[1:] + name
		}
		for i, base := 2, name; b.components[name] != nil; i++ {
			name = fmt.Sprint(base, i)
		}
		b.names[key] = name
		b.components[name] = map[string]any{} // a type that holds itself
		o := b.object(st)
		o["x-schema-from"] = key
		b.components[name] = o
	}
	return map[string]any{"$ref": "#/components/schemas/" + name}
}

func (b *builder) object(st *types.Struct) map[string]any {
	props, required := map[string]any{}, []any{}
	depths := map[string]int{} // the outermost field of a name is the one encoding/json writes
	var fields func(st *types.Struct, optional bool, depth int)
	fields = func(st *types.Struct, optional bool, depth int) {
		for i := range st.NumFields() {
			f := st.Field(i)
			tag := reflect.StructTag(st.Tag(i)).Get("json")
			name, opts, _ := strings.Cut(tag, ",")
			if tag == "-" {
				continue
			}
			if f.Anonymous() && name == "" {
				t := f.Type()
				ptr, isPtr := t.Underlying().(*types.Pointer)
				if isPtr {
					t = ptr.Elem()
				}
				if in, ok := t.Underlying().(*types.Struct); ok {
					fields(in, optional || isPtr, depth+1)
					continue
				}
			}
			if !f.Exported() {
				continue
			}
			if name == "" {
				name = f.Name()
			}
			if d, taken := depths[name]; taken && d <= depth {
				continue
			}
			depths[name] = depth
			required = slices.DeleteFunc(required, func(x any) bool { return x == name })
			s := b.schema(f.Type())
			omit := strings.Contains(opts, "omitzero") || strings.Contains(opts, "omitempty") && canBeEmpty(f.Type())
			if omit {
				s = b.schemaNotNull(f.Type(), s) // left out rather than null
			}
			if strings.Contains(opts, "string") {
				s = map[string]any{"type": "string"}
			}
			props[name] = s
			if !omit && !optional && !slices.Contains(required, any(name)) {
				required = append(required, name)
			}
		}
	}
	fields(st, false, 0)
	out := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		sort.Slice(required, func(i, j int) bool { return required[i].(string) < required[j].(string) })
		out["required"] = required
	}
	return out
}

// canBeEmpty says whether omitempty does anything: encoding/json never finds a struct (time.Time) or an array
// (uuid.UUID) empty, and sends 0001-01-01 and 00000000-....
func canBeEmpty(t types.Type) bool {
	switch t.Underlying().(type) {
	case *types.Struct, *types.Array:
		return false
	}
	return true
}

func (b *builder) schemaNotNull(t types.Type, s map[string]any) map[string]any {
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		return b.schema(ptr.Elem())
	}
	delete(s, "nullable")
	return s
}
