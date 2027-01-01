package ratelimit

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"rampart/internal/auth"
	"rampart/internal/config"
	"rampart/internal/domain"
)

// A full table gives back the room of the callers whose limit has filled up again, and keeps the ones that still owe.
func TestLimiter_AFullTableMakesRoom(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	l := NewLimiter(1, 2)
	l.maxBuckets, l.now = 3, func() time.Time { return now }
	ok := func(key string) bool {
		allowed, _, _, _ := l.Allow(key, 1, 2)
		return allowed
	}
	if !ok("a") || !ok("b") || !ok("owes") || !ok("owes") || ok("owes") {
		t.Fatal("two requests at once are allowed, and the third is not")
	}
	if ok("new") {
		t.Fatal("the table is full, and everybody in it was just here")
	}
	now = now.Add(time.Second) // a and b are full again; the other has one of its two
	if !ok("new") || len(l.buckets) != 2 {
		t.Fatalf("there is room again: %d", len(l.buckets))
	}
	if !ok("owes") || ok("owes") {
		t.Error("what it had used was forgotten")
	}
}

// Requests nobody is known for do not take the room of those somebody is known for.
func TestRateLimit_AddressesLeaveRoomForPeople(t *testing.T) {
	for _, path := range []string{"/api/v1/findings", "/ingest/v1/runs"} {
		authn := auth.NewAuthenticator()
		tenant := domain.NewID()
		token := auth.FormatToken(tenant, "room_for_people_secret_00000001")
		authn.RegisterToken(token, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenant, Subject: "p", Role: auth.RoleViewer, CreatedAt: time.Now().UTC()})
		m := NewMiddleware(config.LimitsConfig{APIPerSecond: 5}, nil, authn)
		m.limiter.maxBuckets, m.addresses.maxBuckets = 4, 4
		h := m.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
		get := func(address, token string) int {
			r := httptest.NewRequest(http.MethodGet, path, nil)
			r.RemoteAddr = address + ":1234"
			r.Header.Set("Authorization", "Bearer "+token)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			return w.Code
		}
		refused := 0
		for i := range 20 {
			if get(fmt.Sprintf("203.0.113.%d", i), "unknown") == http.StatusTooManyRequests {
				refused++
			}
		}
		if refused == 0 {
			t.Errorf("%s: the table of addresses has no end", path)
		}
		if code := get("203.0.113.200", token); code != http.StatusOK {
			t.Errorf("%s: somebody known was refused: %d", path, code)
		}
	}
}
