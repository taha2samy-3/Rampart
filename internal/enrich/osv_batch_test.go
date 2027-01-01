package enrich

import (
	"strings"
	"testing"
)

// A batch ends by what its records weigh, also when the records themselves are not kept (storageMode lightweight).
func TestOSVBatch_EndsByNumberAndByWeight(t *testing.T) {
	text := `{"id":"GHSA-1","details":"` + strings.Repeat("a", 1<<20) + `"}`
	for _, full := range []bool{false, true} {
		rec, ok := readOSVRecord([]byte(text), full)
		if !ok || rec.size != len(text) || (len(rec.raw) > 0) != full {
			t.Fatalf("full %v: %v %d %d", full, ok, rec.size, len(rec.raw))
		}
		var b osvBatch
		n := 1
		for !b.add(rec) {
			n++
		}
		if n != 64 {
			t.Errorf("full %v: the batch ended at %d records of a megabyte", full, n)
		}
		b.empty()
		if len(b.recs) != 0 || b.bytes != 0 {
			t.Errorf("it is not empty: %d %d", len(b.recs), b.bytes)
		}
	}
	small, _ := readOSVRecord([]byte(`{"id":"GHSA-2"}`), false)
	var b osvBatch
	n := 1
	for !b.add(small) {
		n++
	}
	if n != 1000 {
		t.Errorf("the batch ended at %d small records", n)
	}
	for _, bad := range []string{`{`, `{}`, `{"id":7}`} {
		if _, ok := readOSVRecord([]byte(bad), true); ok {
			t.Errorf("%s was read", bad)
		}
	}
}
