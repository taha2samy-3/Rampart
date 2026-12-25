package store

import (
	"context"
	"errors"
	"log/slog"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// queryLog writes a line for a statement the database failed at, and for a connection that did not come in time. The
// handlers answer such a request with 500 or 503 and no cause; the line carries the request's id (telemetry.
// CorrelatingHandler), which is the one the page shows, so the two are found together (D257). It holds the statement and
// never its values.
type queryLog struct{}

type queryKey struct{}

var (
	_ pgx.QueryTracer       = queryLog{}
	_ pgxpool.AcquireTracer = queryLog{}
)

const maxLoggedStatement = 300

func (queryLog) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, queryKey{}, d.SQL)
}

func (queryLog) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryEndData) {
	if !worthLogging(d.Err) {
		return
	}
	sql, _ := ctx.Value(queryKey{}).(string)
	slog.WarnContext(ctx, "database: a statement failed", "error", d.Err, "statement", oneLine(sql))
}

func (queryLog) TraceAcquireStart(ctx context.Context, _ *pgxpool.Pool, _ pgxpool.TraceAcquireStartData) context.Context {
	return ctx
}

func (queryLog) TraceAcquireEnd(ctx context.Context, p *pgxpool.Pool, d pgxpool.TraceAcquireEndData) {
	if !worthLogging(d.Err) {
		return
	}
	st := p.Stat()
	slog.WarnContext(ctx, "database: no connection came in time", "error", d.Err, "in_use", st.AcquiredConns(), "open", st.TotalConns(), "limit", st.MaxConns())
}

// worthLogging leaves out what is not a fault: a person who closed the page, and a serialization conflict or a deadlock,
// which is tried again by the code that expects it.
func worthLogging(err error) bool {
	if !Unavailable(err) || errors.Is(err, context.Canceled) {
		return false
	}
	var state interface{ SQLState() string }
	if errors.As(err, &state) && (state.SQLState() == "40001" || state.SQLState() == "40P01" || state.SQLState() == "55P03") {
		return false
	}
	return true
}

func oneLine(sql string) string {
	s := strings.Join(strings.Fields(sql), " ")
	if len(s) > maxLoggedStatement {
		s = s[:maxLoggedStatement] + "…"
	}
	return s
}
