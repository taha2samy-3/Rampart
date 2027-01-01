package integrations

import "context"

type carefulKey struct{}

// Careful asks a parser to put safety before speed: a server ended while it read this report, and the report or its parser can be the
// reason (docs/16 D285). A WASM parser can then be stopped wherever it is, and is about five times slower.
func Careful(ctx context.Context) context.Context { return context.WithValue(ctx, carefulKey{}, true) }

// IsCareful says whether a parser was asked for it.
func IsCareful(ctx context.Context) bool { return ctx.Value(carefulKey{}) != nil }
