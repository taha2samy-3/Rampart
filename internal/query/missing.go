package query

import (
	"log/slog"
	"net/http"

	"rampart/internal/store"
	"rampart/internal/telemetry"
)

// notFound answers a read that gave no record: 404 when there is none, 503 when the database did not answer. A page that
// is told 404 says that the application does not exist and does not try again; on 503 it tries again by itself (D257).
func notFound(w http.ResponseWriter, err error, title string) {
	if store.Unavailable(err) {
		unavailable(w)
		return
	}
	problem(w, http.StatusNotFound, "not-found", title)
}

// internalProblem answers for an error of the server. Its text goes to the log and never to the caller: it can hold the names and
// addresses of the database (D278).
func internalProblem(w http.ResponseWriter, r *http.Request, title string, err error) {
	if store.Unavailable(err) {
		unavailable(w)
		return
	}
	slog.Error("request failed", "path", r.URL.Path, "title", title, "err", err, "request_id", telemetry.RequestID(r.Context()))
	problem(w, http.StatusInternalServerError, "internal", title)
}

func unavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "2")
	problem(w, http.StatusServiceUnavailable, "unavailable", "The database did not answer in time. Try again in a moment.")
}
