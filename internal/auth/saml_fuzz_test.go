package auth_test

import (
	"encoding/base64"
	"strings"
	"testing"
)

// The ACS reads a SAMLResponse posted by any browser, before anyone is signed in. Whatever the bytes, no session is
// made unless the IdP signed them, and nothing the fuzzer can produce is signed by the IdP's key (D172).
//
// Each input is posted into a real sign-in started for it: "REQID" in the input is replaced with the request id
// of that sign-in, so the fuzzer gets past InResponseTo and the RelayState and exercises the signature checks.
// The seeds are responses for "REQID" built by the real test IdP: unsigned, signed (the replacement breaks the
// signature), signed by another key, and with the name changed after signing.
func FuzzSAMLACSNeverSignsInUnsigned(f *testing.F) {
	e := newSAMLEnv(f)
	other := newSAMLKey(f)
	seed := func(o samlResponseOpts) {
		o.requestID = "REQID"
		raw, err := base64.StdEncoding.DecodeString(buildSAMLResponse(f, e.idpKey, o))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	seed(samlResponseOpts{email: "alice@example.com"})
	seed(samlResponseOpts{signAssertion: true, email: "alice@example.com", groups: []string{"devs"}})
	seed(samlResponseOpts{signResponse: true, email: "alice@example.com"})
	seed(samlResponseOpts{signAssertion: true, signer: &other, email: "mallory@example.com"})
	seed(samlResponseOpts{signAssertion: true, tamperNameID: "admin@example.com", email: "alice@example.com"})
	f.Add([]byte(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" InResponseTo="REQID"/>`))
	f.Add([]byte("not xml at all"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, xml []byte) {
		reqID, relay, cookies := e.start(t)
		body := strings.ReplaceAll(string(xml), "REQID", reqID)
		if _, sess := e.post(base64.StdEncoding.EncodeToString([]byte(body)), relay, cookies); sess != nil {
			t.Fatalf("a session was made from a response the IdP did not sign:\n%s", body)
		}
	})
}
