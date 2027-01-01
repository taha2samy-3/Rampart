// Package httpjson writes the JSON bodies of the API. Its one rule (docs/16 D210): a list is [] and a map is {} when it
// is empty, never null, so a client can read .length of every list the API document says is there. A nil pointer is
// still null: there it means "no value".
package httpjson

import (
	"encoding"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
)

// Write answers with a status and v as JSON.
func Write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = Encode(w, v) // the status is sent; a client that went away is all that can fail here
}

// Encode writes v as JSON, for a handler that sets its own headers.
func Encode(w io.Writer, v any) error {
	if v != nil {
		v = filled(reflect.ValueOf(v), 0).Interface()
	}
	return json.NewEncoder(w).Encode(v)
}

// maxDepth ends the walk of a value that holds itself; encoding/json reports it.
const maxDepth = 500

// filled is v with an empty list or map for each nil one that encoding/json would write as null. The value given is
// never changed: it may be shared with a cache or another request.
func filled(v reflect.Value, depth int) reflect.Value {
	t := v.Type()
	if depth > maxDepth || !holds(t) {
		return v
	}
	switch t.Kind() {
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			return v
		}
		out := reflect.New(t).Elem()
		if t.Kind() == reflect.Interface {
			out.Set(filled(v.Elem(), depth+1))
			return out
		}
		p := reflect.New(t.Elem())
		p.Elem().Set(filled(v.Elem(), depth+1))
		out.Set(p.Convert(t))
		return out
	case reflect.Slice:
		out := reflect.MakeSlice(t, v.Len(), v.Len())
		for i := range v.Len() {
			out.Index(i).Set(filled(v.Index(i), depth+1))
		}
		return out
	case reflect.Array:
		out := reflect.New(t).Elem()
		for i := range v.Len() {
			out.Index(i).Set(filled(v.Index(i), depth+1))
		}
		return out
	case reflect.Map:
		out := reflect.MakeMapWithSize(t, v.Len())
		for it := v.MapRange(); it.Next(); {
			out.SetMapIndex(it.Key(), filled(it.Value(), depth+1))
		}
		return out
	case reflect.Struct:
		out := reflect.New(t).Elem()
		out.Set(v)
		fields(out, depth)
		return out
	}
	return v
}

// fields fills the fields of a struct in place. An embedded struct is walked rather than set, because one of an
// unexported type cannot be set although encoding/json writes its exported fields.
func fields(s reflect.Value, depth int) {
	t := s.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" || !holds(f.Type) {
			continue
		}
		v := s.Field(i)
		if f.Anonymous && f.Type.Kind() == reflect.Struct {
			fields(v, depth+1)
			continue
		}
		if !v.CanSet() || (v.IsZero() && strings.Contains(tag, ",omitzero")) {
			continue // not written, or left out while it is nil
		}
		v.Set(filled(v, depth+1))
	}
}

var (
	marshaler     = reflect.TypeFor[json.Marshaler]()
	textMarshaler = reflect.TypeFor[encoding.TextMarshaler]()
	known         sync.Map // reflect.Type → bool
)

// holds says whether a value of the type can have a nil list or map in it. A type that writes itself has not: what it
// writes is its own affair. Bytes are a string in JSON, and null when there are none.
func holds(t reflect.Type) bool {
	if h, ok := known.Load(t); ok {
		return h.(bool)
	}
	h := walk(t, map[reflect.Type]bool{})
	known.Store(t, h)
	return h
}

func walk(t reflect.Type, seen map[reflect.Type]bool) bool {
	if seen[t] {
		return false // answered by the visit under way
	}
	seen[t] = true
	if t.Kind() != reflect.Interface {
		for _, m := range []reflect.Type{marshaler, textMarshaler} {
			if t.Implements(m) || reflect.PointerTo(t).Implements(m) {
				return false
			}
		}
	}
	switch t.Kind() {
	case reflect.Interface, reflect.Map:
		return true
	case reflect.Slice:
		return t.Elem().Kind() != reflect.Uint8
	case reflect.Pointer, reflect.Array:
		return walk(t.Elem(), seen)
	case reflect.Struct:
		for i := range t.NumField() {
			if walk(t.Field(i).Type, seen) {
				return true
			}
		}
	}
	return false
}
