package telemetry

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLogFailuresMiddleware(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(CorrelatingHandler{slog.NewTextHandler(&buf, nil)}))
	t.Cleanup(func() { slog.SetDefault(old) })
	do := func(h http.HandlerFunc) (string, *httptest.ResponseRecorder) {
		buf.Reset()
		r := httptest.NewRequest("GET", "/api/v1/applications/1?q=what-they-searched", nil)
		r.Header.Set("X-Request-ID", "support-1234")
		w := httptest.NewRecorder()
		RequestIDMiddleware(LogFailuresMiddleware(h)).ServeHTTP(w, r)
		return buf.String(), w
	}
	got, w := do(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) })
	for _, want := range []string{"level=ERROR", "request_id=support-1234", "status=503", "path=/api/v1/applications/1", "method=GET"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not in %q", want, got)
		}
	}
	if w.Code != 503 || strings.Contains(got, "what-they-searched") {
		t.Errorf("code %d, line %q", w.Code, got)
	}
	if got, _ := do(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(501) }); !strings.Contains(got, "level=INFO") {
		t.Errorf("a feature that is not there is not a fault: %q", got)
	}
	for _, code := range []int{200, 404, 409} {
		if got, _ := do(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }); got != "" {
			t.Errorf("%d was logged: %q", code, got)
		}
	}
	if got, _ := do(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }); got != "" {
		t.Errorf("an answer with no code is 200: %q", got)
	}
	// The live stream flushes: the wrapper must keep that.
	if _, w := do(func(w http.ResponseWriter, _ *http.Request) {
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Errorf("flush: %v", err)
		}
	}); !w.Flushed {
		t.Error("the stream was not flushed")
	}
}
