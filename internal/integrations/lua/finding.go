package lua

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	lua "github.com/yuin/gopher-lua"

	"rampart/internal/domain"
)

// maxDepth is how many tables a value may hold in one another. A table that holds itself has no end, and a stack that grows without end
// stops the whole server, not only the script.
const maxDepth = 100

var errDepth = fmt.Errorf("a table holds more than %d tables in one another, or it holds itself", maxDepth)

// texts are the fields of a finding that are text. A script often passes on what the report holds, and there the id of a rule may be a number.
var texts = []string{"rule_id", "rule_name", "rule_description", "scanner_family", "scanner_name", "scanner_version", "category", "tool_record_id",
	"tool_severity", "severity", "title", "description", "cvss_vector", "secret_value",
	"file", "path", "snippet", "purl", "package", "installed_version", "fixed_version", "url", "method", "param", "cve"}

// finding makes a finding of the table that a script emits. The table has the fields of domain.RawFinding under their JSON names, as a line of
// a WASM parser has. A location can also be written flat: file (or path), line, end_line and snippet; purl, package, installed_version and
// fixed_version; url, method and param. cve is one more entry of vuln_ids. A field of the wrong kind is an error, not a finding without it:
// the place of a finding is a part of what tells it from the others (docs/16 D286).
func (p *LuaParser) finding(ctx context.Context, tbl *lua.LTable) (domain.RawFinding, error) {
	var rf domain.RawFinding
	val, err := luaToGoCtx(ctx, tbl)
	if err != nil {
		return rf, err
	}
	given, ok := withoutEmpty(val).(map[string]any)
	if !ok {
		return rf, errors.New("it is empty, or a list")
	}
	for _, k := range texts {
		if n, ok := given[k].(float64); ok {
			given[k] = strconv.FormatFloat(n, 'f', -1, 64)
		}
	}
	if err := numberCWEs(given); err != nil {
		return rf, err
	}

	var flat struct {
		File             string `json:"file"`
		Path             string `json:"path"`
		Line             int    `json:"line"`
		EndLine          int    `json:"end_line"`
		Snippet          string `json:"snippet"`
		Purl             string `json:"purl"`
		Package          string `json:"package"`
		InstalledVersion string `json:"installed_version"`
		FixedVersion     string `json:"fixed_version"`
		URL              string `json:"url"`
		Method           string `json:"method"`
		Param            string `json:"param"`
		CVE              string `json:"cve"`
	}
	data, err := json.Marshal(given)
	if err != nil {
		return rf, errors.New("it holds a number that is not one")
	}
	for _, into := range []any{&rf, &flat} {
		if err := json.Unmarshal(data, into); err != nil {
			return domain.RawFinding{}, wrongKind(err)
		}
	}

	if file := first(flat.File, flat.Path); rf.Location.Code == nil && (file != "" || flat.Line > 0 || flat.Snippet != "") {
		rf.Location.Code = &domain.CodeLocation{FilePath: file, StartLine: flat.Line, EndLine: flat.EndLine, Snippet: flat.Snippet}
	}
	if rf.Location.Package == nil && (flat.Purl != "" || flat.Package != "") {
		rf.Location.Package = &domain.PackageLocation{Purl: flat.Purl, ComponentName: flat.Package, InstalledVersion: flat.InstalledVersion, FixedVersion: flat.FixedVersion}
	}
	if rf.Location.Web == nil && flat.URL != "" {
		rf.Location.Web = &domain.WebLocation{NormalizedURL: flat.URL, Method: flat.Method, Parameter: flat.Param}
	}
	if flat.CVE != "" && !slices.Contains(rf.VulnIDs, flat.CVE) {
		rf.VulnIDs = append([]string{flat.CVE}, rf.VulnIDs...)
	}

	rf.Title, rf.RuleID = first(rf.Title, rf.RuleID), first(rf.RuleID, rf.Title)
	if rf.Title == "" {
		return domain.RawFinding{}, errors.New("it has neither rule_id nor title")
	}
	rf.Category = domain.FindingCategory(first(string(rf.Category), p.spec.Category, string(domain.CategorySAST)))
	rf.ScannerFamily = first(rf.ScannerFamily, p.spec.Family)
	rf.ToolSeverity = first(rf.ToolSeverity, string(rf.Severity))
	if word := first(string(rf.Severity), rf.ToolSeverity); word == "" {
		rf.Severity = domain.SeverityMedium // nothing is said about it: as for a WASM parser
	} else {
		rf.Severity = domain.ParseSeverity(word) // a word that nobody knows is "unknown", and not a guess
	}

	// Without attributes of its own a finding keeps all that the script said, so a field that Rampart has no place for is still shown.
	for _, k := range []string{"secret_value", "secret", "Secret"} {
		delete(given, k)
		delete(rf.Attributes, k)
	}
	if rf.Attributes == nil {
		rf.Attributes = given
	}
	if len(rf.RawPayload) == 0 && rf.Category != domain.CategorySecret && rf.SecretValue == "" { // D42
		if rf.RawPayload, err = json.Marshal(given); err != nil {
			return domain.RawFinding{}, err
		}
	}
	return rf, nil
}

// numberCWEs takes the numbers out of cwes that are written as text: "89" and "CWE-89".
func numberCWEs(given map[string]any) error {
	list, ok := given["cwes"].([]any)
	if !ok {
		return nil // absent, or of a kind that the reading of the fields refuses
	}
	for i, v := range list {
		s, ok := v.(string)
		if !ok {
			continue
		}
		n, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(s)), "CWE-"))
		if err != nil {
			return errors.New("cwes holds a text that is not the number of a CWE")
		}
		list[i] = float64(n)
	}
	return nil
}

// wrongKind says which field has a value of the wrong kind, without the value: a report can hold secrets.
func wrongKind(err error) error {
	var kind *json.UnmarshalTypeError
	if !errors.As(err, &kind) {
		return errors.New("a field has a value that cannot be read")
	}
	what, _, _ := strings.Cut(kind.Value, " ") // "number 42.5" is told as "number"
	wants := kind.Type.Kind().String()
	switch wants {
	case "slice":
		wants = "list"
	case "struct", "map", "ptr":
		wants = "table with names"
	case "int":
		wants = "whole number"
	}
	switch what {
	case "array":
		what = "list"
	case "object":
		what = "table with names"
	}
	return fmt.Errorf("%s holds a %s, not a %s", kind.Field, what, wants)
}

// withoutEmpty leaves out the empty tables and what is nil. Lua has one kind of table, so an empty one says neither "list" nor "names".
func withoutEmpty(v any) any {
	switch v := v.(type) {
	case []any:
		v = slices.DeleteFunc(v, func(e any) bool { return e == nil })
		for i := range v {
			v[i] = withoutEmpty(v[i])
		}
		v = slices.DeleteFunc(v, func(e any) bool { return e == nil })
		if len(v) == 0 {
			return nil
		}
		return v
	case map[string]any:
		for k := range v {
			if v[k] = withoutEmpty(v[k]); v[k] == nil {
				delete(v, k)
			}
		}
		if len(v) == 0 {
			return nil
		}
		return v
	}
	return v
}

func first(s ...string) string {
	for _, v := range s {
		if v != "" {
			return v
		}
	}
	return ""
}

const maxToGoNodes = 100000

var (
	errNodeLimit = errors.New("lua value exceeds node limit")
	errCycle     = errors.New("lua table contains a cycle")
)

type toGoBudget struct {
	ctx       context.Context
	remaining int
	active    map[*lua.LTable]bool
}

func luaToGo(val lua.LValue) (any, error) {
	return luaToGoCtx(context.Background(), val)
}

func luaToGoCtx(ctx context.Context, val lua.LValue) (any, error) {
	b := &toGoBudget{ctx: ctx, remaining: maxToGoNodes, active: make(map[*lua.LTable]bool)}
	return toGo(val, 0, b)
}

func toGo(val lua.LValue, depth int, b *toGoBudget) (any, error) {
	if b.ctx != nil && b.ctx.Err() != nil {
		return nil, b.ctx.Err()
	}
	if depth > maxDepth {
		return nil, errDepth
	}
	b.remaining--
	if b.remaining < 0 {
		return nil, errNodeLimit
	}
	switch v := val.(type) {
	case *lua.LNilType:
		return nil, nil
	case lua.LBool:
		return bool(v), nil
	case lua.LNumber:
		return float64(v), nil
	case lua.LString:
		return string(v), nil
	case *lua.LTable:
		if b.active[v] {
			return nil, errCycle
		}
		b.active[v] = true
		defer delete(b.active, v)
		if n := v.MaxN(); n > 0 { // a list
			if n > b.remaining {
				return nil, errNodeLimit
			}
			list := make([]any, n)
			for i := range list {
				e, err := toGo(v.RawGetInt(i+1), depth+1, b)
				if err != nil {
					return nil, err
				}
				list[i] = e
			}
			return list, nil
		}
		m := map[string]any{}
		var err error
		v.ForEach(func(key, val lua.LValue) {
			if err == nil {
				m[key.String()], err = toGo(val, depth+1, b)
			}
		})
		return m, err
	default:
		return v.String(), nil
	}
}
