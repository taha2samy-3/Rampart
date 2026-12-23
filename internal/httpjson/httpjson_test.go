package httpjson

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

type inner struct {
	Tags []string `json:"tags"`
}

type outer struct {
	inner
	*Shared
	Name    string           `json:"name"`
	Items   []inner          `json:"items"`
	Labels  map[string]int   `json:"labels"`
	Next    *inner           `json:"next"`
	Gone    *inner           `json:"gone"`
	Left    []string         `json:"left,omitempty"`
	Zero    []string         `json:"zero,omitzero"`
	Any     any              `json:"any"`
	Nothing any              `json:"nothing"`
	Raw     json.RawMessage  `json:"raw"`
	Bytes   []byte           `json:"bytes"`
	At      time.Time        `json:"at"`
	Pair    [2][]int         `json:"pair"`
	Deep    map[string][]int `json:"deep"`
	Hidden  []string         `json:"-"`
	private []string
}

type Shared struct {
	Shares []int `json:"shares"`
}

type node struct {
	Name string  `json:"name"`
	Kids []*node `json:"kids"`
}

// self writes itself; its list is not the package's to change.
type self struct{ L []int }

func (s self) MarshalJSON() ([]byte, error) { return json.Marshal(map[string]any{"mine": s.L}) }

func encode(t *testing.T, v any) string {
	t.Helper()
	var b bytes.Buffer
	if err := Encode(&b, v); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(b.String())
}

func TestEmptyListsAndMapsAreNotNull(t *testing.T) {
	v := outer{Shared: &Shared{}, Items: []inner{{}}, Next: &inner{}, Any: map[string]any{"a": []int(nil), "b": nil}, Deep: map[string][]int{"x": nil}}
	const want = `{"tags":[],"shares":[],"name":"","items":[{"tags":[]}],"labels":{},"next":{"tags":[]},"gone":null,"any":{"a":[],"b":null},"nothing":null,` +
		`"raw":null,"bytes":null,"at":"0001-01-01T00:00:00Z","pair":[[],[]],"deep":{"x":[]}}`
	for name, in := range map[string]any{"a struct": v, "a pointer": &v} {
		if got := encode(t, in); got != want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, want)
		}
	}
	for in, want := range map[any]string{nil: "null", 3: "3", "x": `"x"`, true: "true"} {
		if got := encode(t, in); got != want {
			t.Errorf("%v: %s", in, got)
		}
	}
	if got := encode(t, []string(nil)); got != "[]" {
		t.Errorf("a list by itself: %s", got)
	}
	if got := encode(t, map[string]string(nil)); got != "{}" {
		t.Errorf("a map by itself: %s", got)
	}
	if got := encode(t, (*outer)(nil)); got != "null" {
		t.Errorf("no value: %s", got)
	}
	if got := encode(t, []any{self{}, &self{}}); got != `[{"mine":null},{"mine":null}]` {
		t.Errorf("a type that writes itself: %s", got)
	}
	if got := encode(t, node{Name: "a", Kids: []*node{{Name: "b"}, nil}}); got != `{"name":"a","kids":[{"name":"b","kids":[]},null]}` {
		t.Errorf("a type that holds itself: %s", got)
	}
}

// A handler may answer with a value a cache or another request holds.
func TestTheValueGivenIsNotChanged(t *testing.T) {
	kid := &node{Name: "kid"}
	v := &outer{Items: []inner{{}}, Next: &inner{}, Any: map[string]any{"a": []int(nil), "n": kid}, Deep: map[string][]int{"x": nil}, private: []string{"p"}}
	encode(t, v)
	want := &outer{Items: []inner{{}}, Next: &inner{}, Any: map[string]any{"a": []int(nil), "n": &node{Name: "kid"}}, Deep: map[string][]int{"x": nil}, private: []string{"p"}}
	if !reflect.DeepEqual(v, want) || kid.Kids != nil {
		t.Errorf("changed: %+v", v)
	}
}

// What has no nil list in it is written as encoding/json writes it.
func TestTheRestIsEncodingJSON(t *testing.T) {
	v := outer{inner: inner{Tags: []string{"<a>"}}, Shared: &Shared{Shares: []int{1}}, Items: []inner{{Tags: []string{"b"}}}, Labels: map[string]int{"z": 1, "a": 2}, Left: []string{"l"}, Zero: []string{},
		Any: []any{1.5, "x", nil}, Raw: json.RawMessage(`{"k":null}`), Bytes: []byte("hi"), At: time.Unix(0, 0).UTC(), Pair: [2][]int{{1}, {2}}, Deep: map[string][]int{"x": {1}}}
	want, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if got := encode(t, v); got != string(want) {
		t.Errorf("\n got %s\nwant %s", got, want)
	}
}

func TestAValueThatHoldsItselfIsAnError(t *testing.T) {
	n := &node{Name: "a"}
	n.Kids = []*node{n}
	if err := Encode(&bytes.Buffer{}, n); err == nil {
		t.Error("a cycle was written")
	}
}

func TestWrite(t *testing.T) {
	w := httptest.NewRecorder()
	Write(w, 201, map[string]any{"items": []int(nil)})
	if w.Code != 201 || w.Header().Get("Content-Type") != "application/json" || w.Body.String() != "{\"items\":[]}\n" {
		t.Errorf("%d %v %q", w.Code, w.Header(), w.Body.String())
	}
}

func BenchmarkEncode(b *testing.B) {
	items := make([]outer, 200)
	for i := range items {
		items[i] = outer{Name: "x", Items: []inner{{}, {}}}
	}
	for b.Loop() {
		_ = Encode(&bytes.Buffer{}, map[string]any{"items": items})
	}
}

func BenchmarkPlain(b *testing.B) {
	items := make([]outer, 200)
	for i := range items {
		items[i] = outer{Name: "x", Items: []inner{{}, {}}}
	}
	for b.Loop() {
		_ = json.NewEncoder(&bytes.Buffer{}).Encode(map[string]any{"items": items})
	}
}
