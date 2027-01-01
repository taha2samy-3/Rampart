package telemetry

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/felixge/httpsnoop"
)

// LogFailuresMiddleware writes a line for every request that is answered with 5xx. The page shows such a request's id and
// asks the person to pass it on, so the id must be findable in the log (D257). It goes inside RequestIDMiddleware.
func LogFailuresMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		status := 0
		wrapped := httpsnoop.Wrap(w, httpsnoop.Hooks{
			WriteHeader: func(write httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
				return func(code int) {
					if status == 0 && code >= 200 {
						status = code
					}
					write(code)
				}
			},
		})
		next.ServeHTTP(wrapped, r)
		if status < 500 {
			return
		}
		// 501 is a feature this server does not have: a fact about it, not a fault.
		level := slog.LevelError
		if status == http.StatusNotImplemented {
			level = slog.LevelInfo
		}
		// The path holds ids and no secrets; the query string may hold what a person searched for, so it is left out.
		slog.Log(r.Context(), level, "request failed", "status", status, "method", r.Method, "path", r.URL.Path, "took", time.Since(start).Round(time.Millisecond).String())
	})
}
