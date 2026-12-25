package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestUnavailable(t *testing.T) {
	pg := func(code string) error { return fmt.Errorf("reading: %w", &pgconn.PgError{Code: code}) }
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"none":                    {nil, false},
		"no such record":          {fmt.Errorf("app: %w", ErrNotFound), false},
		"no row":                  {pgx.ErrNoRows, false},
		"some other error":        {errors.New("not one of yours"), false},
		"no time left":            {fmt.Errorf("begin: %w", context.DeadlineExceeded), true},
		"the caller left":         {context.Canceled, true},
		"no connection":           {fmt.Errorf("begin: %w", &pgconn.ConnectError{}), true},
		"the pool is closed":      {errors.New("closed pool"), true},
		"too many connections":    {pg("53300"), true},
		"the server is stopping":  {pg("57P01"), true},
		"PgBouncer gave up":       {pg("08P01"), true},
		"an id that is not one":   {pg("22P02"), false},
		"a constraint":            {pg("23503"), false},
		"a statement of ours":     {pg("42703"), true},
		"cut off in the middle":   {io.ErrUnexpectedEOF, false},
		"a statement was too old": {pg("57014"), true},
	} {
		if got := Unavailable(tc.err); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

func TestQueryLog(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	end := func(err error) string {
		buf.Reset()
		ctx := queryLog{}.TraceQueryStart(context.Background(), nil, pgx.TraceQueryStartData{SQL: "SELECT 1\n\t FROM x WHERE a = $1 " + strings.Repeat("y", 500), Args: []any{"a-secret-value"}})
		queryLog{}.TraceQueryEnd(ctx, nil, pgx.TraceQueryEndData{Err: err})
		return buf.String()
	}
	got := end(&pgconn.PgError{Code: "53300", Message: "too many connections"})
	if !strings.Contains(got, "too many connections") || !strings.Contains(got, "SELECT 1 FROM x") || len(got) > 700 {
		t.Errorf("the line says what failed, short and on one line: %q", got)
	}
	if strings.Contains(got, "a-secret-value") {
		t.Error("a value of the statement is in the log")
	}
	for _, quiet := range []error{nil, context.Canceled, pgx.ErrNoRows, &pgconn.PgError{Code: "23505"}, &pgconn.PgError{Code: "40001"}, &pgconn.PgError{Code: "40P01"}} {
		if got := end(quiet); got != "" {
			t.Errorf("%v is not a fault, and was logged: %q", quiet, got)
		}
	}
}
