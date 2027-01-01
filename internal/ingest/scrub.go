package ingest

import "io"

// A report may hold a NUL byte, raw or as the JSON escape \u0000 (a scanner copying a binary string, or a hostile
// file). PostgreSQL stores neither in text or jsonb, so one such record made the whole merge fail with HTTP 500.
// scrubNUL replaces them in the stream, keeping the length so nothing shifts: 0x00 becomes a space, \u0000 becomes
// � (the replacement character).
type nulScrubber struct {
	r       io.Reader
	hold    []byte // trailing partial escape sequence
	pending []byte // already-scrubbed bytes waiting for a small caller buffer
	escaped bool   // odd trailing backslashes carried across read boundaries
}

func scrubNUL(r io.Reader) io.Reader { return &nulScrubber{r: r} }

var (
	nulEscape      = []byte{'\\', 'u', '0', '0', '0', '0'}
	nulReplacement = []byte{'\\', 'u', 'f', 'f', 'f', 'd'}
)

func (s *nulScrubber) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(s.pending) > 0 {
		n := copy(p, s.pending)
		s.pending = s.pending[n:]
		return n, nil
	}
	chunk := make([]byte, max(len(p), 64))
	n := copy(chunk, s.hold)
	s.hold = s.hold[:0]
	m, err := s.r.Read(chunk[n:])
	n += m
	b := chunk[:n]
	for i := 0; i < len(b); i++ {
		if b[i] == 0 {
			b[i] = ' '
		}
	}
	outLen := len(b)
	if err == nil {
		// Hold back a tail that could still become \u0000 when the next bytes arrive.
		for k := len(nulEscape) - 1; k >= 1; k-- {
			if len(b) >= k && string(b[len(b)-k:]) == string(nulEscape[:k]) {
				s.hold = append(s.hold, b[len(b)-k:]...)
				outLen -= k
				break
			}
		}
	}
	// Replace only unescaped \u0000 (even number of preceding backslashes), preserving literal \\u0000 (03-039).
	esc := s.escaped
	for i := 0; i < outLen; i++ {
		if !esc && i+len(nulEscape) <= outLen && string(b[i:i+len(nulEscape)]) == string(nulEscape) {
			copy(b[i:], nulReplacement)
			i += len(nulEscape) - 1
			esc = false
			continue
		}
		if b[i] == '\\' {
			esc = !esc
		} else {
			esc = false
		}
	}
	s.escaped = esc
	copied := copy(p, b[:outLen])
	if copied < outLen {
		s.pending = append(s.pending[:0], b[copied:outLen]...)
	}
	return copied, err
}
