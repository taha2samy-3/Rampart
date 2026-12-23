package sqlbuilder

import (
	"strings"
	"testing"
)

// Every one-character change to a signed cursor, in its payload or in its signature, is refused (D16): a client
// cannot move its position, change the filter it claims, or forge a cursor. Exhaustive over the cursor, so it does not
// depend on what a particular signature happens to end with.
func TestDecodeCursorRefusesEveryOneCharacterChange(t *testing.T) {
	secret := []byte("test-secret-key-32-bytes-minimum")
	c := &Cursor{SortKey: "-score", SortVal: "850", ID: "4b0c6f5e-2a51-4c8e-9a1f-0d3b7e2c9f10", Filter: "state:open"}
	token := c.Encode(secret)
	if got, err := DecodeCursor(token, secret); err != nil || *got != *c {
		t.Fatalf("the untouched cursor must decode: %+v, %v", got, err)
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_."
	changed := 0
	for i := range len(token) {
		for _, r := range alphabet {
			if byte(r) == token[i] {
				continue
			}
			forged := token[:i] + string(r) + token[i+1:]
			got, err := DecodeCursor(forged, secret)
			if err == nil && *got != *c {
				t.Fatalf("position %d changed to %q decoded to another cursor: %+v", i, r, got)
			}
			if err == nil {
				// The only accepted changes are those base64 or hex decoding cannot see (padding bits of the last
				// base64 character). They decode to the same cursor, so they carry nothing forged.
				continue
			}
			changed++
		}
	}
	if changed < len(token)*(len(alphabet)-2) {
		t.Fatalf("only %d of the one-character changes were refused", changed)
	}
}

// A cursor signed with another key, an empty key, or cut short is refused.
func TestDecodeCursorRefusesOtherKeysAndTruncation(t *testing.T) {
	secret := []byte("test-secret-key-32-bytes-minimum")
	c := &Cursor{SortKey: "-seen", SortVal: "2026-12-01T00:00:00Z", ID: "x", Filter: ""}
	token := c.Encode(secret)
	for name, tc := range map[string]struct {
		token  string
		secret []byte
	}{
		"other key":         {token, []byte("another-secret-key-32-bytes-min!")},
		"empty key":         {token, nil},
		"signature cut":     {token[:len(token)-4], secret},
		"payload only":      {token[:strings.LastIndex(token, ".")], secret},
		"signature only":    {token[strings.LastIndex(token, ".")+1:], secret},
		"two dots":          {token + ".00", secret},
		"empty":             {"", secret},
		"signature not hex": {token[:strings.LastIndex(token, ".")+1] + strings.Repeat("z", 64), secret},
	} {
		if got, err := DecodeCursor(tc.token, tc.secret); err == nil {
			t.Errorf("%s: accepted as %+v", name, got)
		}
	}
}
