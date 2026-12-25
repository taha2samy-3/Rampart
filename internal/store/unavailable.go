package store

import (
	"context"
	"errors"
	"net"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// Unavailable reports whether err says that the database did not answer (no connection, a timeout, a server that is
// stopping or out of connections), or that it failed at the statement. It is false for a record that is not there and for
// input the database refused, so a caller can tell "there is none" from "I could not look".
func Unavailable(err error) bool {
	if err == nil || errors.Is(err, ErrNotFound) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || pgconn.Timeout(err) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var ce *pgconn.ConnectError
	var ne net.Error
	if errors.As(err, &ce) || errors.As(err, &ne) {
		return true
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		// 22: a value the database cannot read, for example an id that is not one. 23: a constraint.
		return !strings.HasPrefix(pe.Code, "22") && !strings.HasPrefix(pe.Code, "23")
	}
	return strings.Contains(err.Error(), "conn closed") || strings.Contains(err.Error(), "closed pool") // pgx names these only in words
}
