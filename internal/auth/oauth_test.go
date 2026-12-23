package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testOAuth(t *testing.T, change func(*OAuthDeps)) (*OAuth, error) {
	t.Helper()
	sm, err := NewSessionManager(nil, SessionConfig{Key: []byte(strings.Repeat("k", 32))})
	if err != nil {
		t.Fatal(err)
	}
	d := OAuthDeps{Store: noGrants{}, Sessions: sm, PublicURL: "https://rampart.example"}
	if change != nil {
		change(&d)
	}
	return NewOAuth(d, []byte(strings.Repeat("k", 32)))
}

type noGrants struct{ AssistantStore }

// Assistants are sent to server.publicUrl, so without a safe one there is no way to connect any.
func TestOAuth_NeedsAnAddressOfItsOwn(t *testing.T) {
	for u, ok := range map[string]bool{"https://rampart.example": true, "https://rampart.example/": true, "http://localhost:8080": true, "http://127.0.0.1": true, "": false, "rampart.example": false,
		"http://rampart.example": false, "https://rampart.example/app": false, "https://rampart.example?x=1": false} {
		if o, err := testOAuth(t, func(d *OAuthDeps) { d.PublicURL = u }); (err == nil) != ok {
			t.Errorf("%q: %v", u, err)
		} else if ok && strings.Contains(strings.TrimPrefix(o.ResourceURL(), "https://"), "//mcp") {
			t.Errorf("%q: %s", u, o.ResourceURL())
		}
	}
	if _, err := testOAuth(t, func(d *OAuthDeps) { d.Sessions = nil }); err == nil {
		t.Error("nobody can sign in, and assistants may connect")
	}
}

// The document of a client is read at its own address, is about that client, and is not read again for a while.
func TestOAuth_ClientDocuments(t *testing.T) {
	var reads int
	docs := http.NewServeMux()
	srv := httptest.NewTLSServer(docs)
	defer srv.Close()
	serve := func(path, typ string, v any) string {
		docs.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
			reads++
			w.Header().Set("Content-Type", typ)
			_ = json.NewEncoder(w).Encode(v)
		})
		return srv.URL + path
	}
	doc := func(path string, over map[string]any) string {
		v := map[string]any{"client_id": srv.URL + path, "client_name": "Desk", "redirect_uris": []string{"http://127.0.0.1/cb"}}
		for k, x := range over {
			v[k] = x
		}
		return serve(path, "application/json", v)
	}
	o, err := testOAuth(t, func(d *OAuthDeps) { d.Fetch = srv.Client() })
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	o.SetClock(func() time.Time { return now })

	good := doc("/client.json", nil)
	for range 3 {
		if c, err := o.client(context.Background(), good); err != nil || c.Name != "Desk" || c.ID != good || !c.allows("http://127.0.0.1:7777/cb") || c.allows("https://evil.example/cb") {
			t.Fatalf("%+v %v", c, err)
		}
	}
	if reads != 1 {
		t.Errorf("read %d times within ten minutes", reads)
	}
	now = now.Add(11 * time.Minute)
	if _, err := o.client(context.Background(), good); err != nil || reads != 2 {
		t.Errorf("later: %v, read %d times", err, reads)
	}

	docs.HandleFunc("/moved.json", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/target.json", http.StatusFound) })
	doc("/target.json", map[string]any{"client_id": srv.URL + "/moved.json"}) // it is about the client that was asked for, and at another address
	docs.HandleFunc("/padded.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"client_id":"` + srv.URL + `/padded.json","redirect_uris":["https://a.example/"]}` + strings.Repeat(" ", maxClientDoc)))
	})
	for what, id := range map[string]string{
		"about another client":      doc("/other.json", map[string]any{"client_id": good}),
		"with a secret":             doc("/secret.json", map[string]any{"client_secret": "s"}),
		"with a bad address":        doc("/http.json", map[string]any{"redirect_uris": []string{"http://a.example/"}}),
		"with no address":           doc("/none.json", map[string]any{"redirect_uris": nil}),
		"that is a page":            serve("/page", "text/html", map[string]any{"client_id": srv.URL + "/page", "redirect_uris": []string{"https://a.example/"}}),
		"that is very long":         doc("/long.json", map[string]any{"client_uri": strings.Repeat("x", maxClientDoc)}),
		"with a long end":           srv.URL + "/padded.json",
		"that moved":                srv.URL + "/moved.json",
		"that is not there":         srv.URL + "/gone.json",
		"at the root":               srv.URL + "/",
		"at no path":                srv.URL,
		"over http":                 "http" + strings.TrimPrefix(good, "https"),
		"with a fragment":           good + "#x",
		"with a name in it":         strings.Replace(good, "https://", "https://u:p@", 1),
		"with dots":                 srv.URL + "/a/../client.json",
		"at an address of a mile":   good + "?" + strings.Repeat("x", 500),
		"at a server that is false": "https://127.0.0.1:1/client.json",
	} {
		if c, err := o.client(context.Background(), id); err == nil {
			t.Errorf("a document %s was taken: %+v", what, c)
		}
	}

	// Many clients do not fill the memory.
	many := srv.URL + "/many/"
	docs.HandleFunc("/many/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/cimd+json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{"client_id": srv.URL + r.URL.Path, "redirect_uris": []string{"https://a.example/"}})
	})
	for i := range maxKnownClients + 5 {
		if _, err := o.client(context.Background(), many+strings.Repeat("a", i+1)); err != nil {
			t.Fatal(err)
		}
	}
	if len(o.known) > maxKnownClients {
		t.Errorf("%d are kept", len(o.known))
	}

	// Switched off, nothing is fetched.
	off, _ := testOAuth(t, nil)
	if _, err := off.client(context.Background(), good); err == nil {
		t.Error("a document was read while that is switched off")
	}
}

// The id of a client is good at the server that gave it, on every replica, and nowhere else.
func TestOAuth_ClientsAreSealedAndNotStored(t *testing.T) {
	one, _ := testOAuth(t, nil)
	two, _ := testOAuth(t, nil)
	w := httptest.NewRecorder()
	one.register(w, httptest.NewRequest("POST", "/oauth/register", strings.NewReader(`{"client_name":"  Desk\n\u200bapp  ","redirect_uris":["https://a.example/cb"]}`)))
	var v struct {
		ID   string `json:"client_id"`
		Name string `json:"client_name"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || w.Code != http.StatusCreated || v.Name != "Deskapp" && v.Name != "Desk app" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if c, err := two.client(context.Background(), v.ID); err != nil || !c.allows("https://a.example/cb") || c.allows("https://a.example:444/cb") || c.allows("https://a.example/cb/x") {
		t.Errorf("the other replica: %+v %v", c, err)
	}
	other, err := NewOAuth(two.OAuthDeps, []byte(strings.Repeat("z", 32)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.client(context.Background(), v.ID); err == nil {
		t.Error("another server knows the client")
	}
	for _, body := range []string{"", "[]", `{"redirect_uris":"x"}`, `{"redirect_uris":["https://a.example/` + strings.Repeat("x", 20<<10) + `"]}`} {
		w := httptest.NewRecorder()
		if one.register(w, httptest.NewRequest("POST", "/oauth/register", strings.NewReader(body))); w.Code != http.StatusBadRequest {
			t.Errorf("%.40q: %d", body, w.Code)
		}
	}
}

func TestVerifyPKCE(t *testing.T) {
	// The example of RFC 7636, appendix B.
	const v, c = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if !verifyPKCE(v, c) || verifyPKCE(v, c[:42]+"N") || verifyPKCE(v[:42], c) || verifyPKCE(strings.Repeat("x", 129), c) || verifyPKCE("", "") {
		t.Error("PKCE")
	}
}
