package mapping

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"strings"
)

var (
	// ErrFatal marks non-recoverable stream errors (limit exceeded, max depth, syntax error, cancellation).
	ErrFatal = errors.New("mapping: fatal stream error")
	// ErrMaxRecords is returned when the configured maxRecords limit is reached.
	ErrMaxRecords = fmt.Errorf("%w: exceeded maxRecords limit", ErrFatal)
	// ErrMaxDepth is returned when JSON nesting exceeds the configured maxDepth limit.
	ErrMaxDepth = fmt.Errorf("%w: exceeded maxDepth limit", ErrFatal)
)

const (
	maxDocBytes       = 1 << 20
	maxJSONLLineBytes = 16 << 20
)

// PathSegment represents one step in a parsed JSON path.
type PathSegment struct {
	Name    string // property name, or "" if array wildcard
	IsArray bool   // true for [*]
}

// ParsePath parses a JSON path like "$.dependencies[*].vulns[*]" or "$.results[*]".
func ParsePath(path string) ([]PathSegment, error) {
	path = strings.TrimSpace(path)
	if strings.HasPrefix(path, "$.") {
		path = path[2:]
	} else if strings.HasPrefix(path, "$") {
		path = path[1:]
	}

	parts := strings.Split(path, ".")
	var segments []PathSegment

	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}

		if strings.HasSuffix(p, "[*]") {
			name := strings.TrimSuffix(p, "[*]")
			if name != "" {
				segments = append(segments, PathSegment{Name: name, IsArray: false})
			}
			segments = append(segments, PathSegment{Name: "", IsArray: true})
		} else {
			segments = append(segments, PathSegment{Name: p, IsArray: false})
		}
	}

	if len(segments) == 0 {
		return nil, errors.New("empty path selector")
	}
	return segments, nil
}

// StreamItem yields one record with its parent and top-level doc properties.
type StreamItem struct {
	Rec    map[string]any
	Parent map[string]any
	Doc    map[string]any
}

// StreamJSONLRecords streams newline-delimited JSON object records with bounded line length, depth, and record caps.
func StreamJSONLRecords(ctx context.Context, r io.Reader, maxRecords, maxDepth int) iter.Seq2[StreamItem, error] {
	return func(yield func(StreamItem, error) bool) {
		br := bufio.NewReaderSize(r, 64<<10)
		doc := make(map[string]any)
		recordCount := 0
		lineNum := 0

		for {
			if ctx.Err() != nil {
				yield(StreamItem{}, fmt.Errorf("%w: %w", ErrFatal, ctx.Err()))
				return
			}
			line, err := readLineBounded(br, maxJSONLLineBytes)
			if err != nil && err != io.EOF {
				yield(StreamItem{}, fmt.Errorf("%w: line %d: %w", ErrFatal, lineNum+1, err))
				return
			}
			if len(line) > 0 || err == nil {
				lineNum++
				trimmed := bytes.TrimSpace(line)
				if len(trimmed) > 0 {
					if maxRecords > 0 && recordCount >= maxRecords {
						yield(StreamItem{}, fmt.Errorf("%w (%d)", ErrMaxRecords, maxRecords))
						return
					}
					dec := json.NewDecoder(bytes.NewReader(trimmed))
					val, derr := decodeValueWithDepth(ctx, dec, 0, maxDepth)
					if derr != nil {
						yield(StreamItem{}, fmt.Errorf("line %d: %w", lineNum, derr))
						return
					}
					if _, trailingErr := dec.Token(); trailingErr != io.EOF {
						yield(StreamItem{}, fmt.Errorf("%w: line %d: trailing data after JSON value", ErrFatal, lineNum))
						return
					}
					rec, ok := val.(map[string]any)
					if !ok {
						if !yield(StreamItem{}, fmt.Errorf("decode record: expected object on line %d, got %T", lineNum, val)) {
							return
						}
					} else {
						recordCount++
						if !yield(StreamItem{Rec: rec, Parent: map[string]any{}, Doc: doc}, nil) {
							return
						}
					}
				}
			}
			if err == io.EOF {
				return
			}
		}
	}
}

func readLineBounded(br *bufio.Reader, limit int) ([]byte, error) {
	var buf []byte
	for {
		chunk, isPrefix, err := br.ReadLine()
		if len(buf)+len(chunk) > limit {
			return nil, fmt.Errorf("JSONL line exceeds %d bytes", limit)
		}
		buf = append(buf, chunk...)
		if err != nil {
			return buf, err
		}
		if !isPrefix {
			return buf, nil
		}
	}
}

// StreamRecords streams matching records from an io.Reader according to the path selector.
func StreamRecords(ctx context.Context, r io.Reader, recordsPath string, parentVar string, maxRecords, maxDepth int) iter.Seq2[StreamItem, error] {
	return func(yield func(StreamItem, error) bool) {
		segments, err := ParsePath(recordsPath)
		if err != nil {
			yield(StreamItem{}, fmt.Errorf("%w: invalid records path: %w", ErrFatal, err))
			return
		}

		// If the input is seekable, scan top-level scalar metadata before streaming records so field order
		// does not affect CEL expressions. Otherwise spool non-array streams to a temporary file.
		var doc map[string]any
		passReader := r
		var rs io.ReadSeeker
		var startPos int64
		var tmpFile *os.File

		if s, ok := r.(io.ReadSeeker); ok {
			pos, serr := s.Seek(0, io.SeekCurrent)
			if serr == nil {
				rs = s
				startPos = pos
			}
		}

		if rs != nil {
			var isArray bool
			doc, isArray, err = scanDocMetadata(ctx, rs, maxDepth)
			if err != nil {
				yield(StreamItem{}, err)
				return
			}
			if _, serr := rs.Seek(startPos, io.SeekStart); serr != nil {
				yield(StreamItem{}, fmt.Errorf("%w: rewind stream: %w", ErrFatal, serr))
				return
			}
			if isArray {
				doc = make(map[string]any)
			}
		} else {
			br := bufio.NewReaderSize(r, 64<<10)
			first, perr := peekFirstNonSpace(br)
			if perr != nil {
				yield(StreamItem{}, fmt.Errorf("%w: reading root token: %w", ErrFatal, perr))
				return
			}
			if first == '[' {
				doc = make(map[string]any)
				passReader = br
			} else {
				tmpFile, err = os.CreateTemp("", "rampart-mapping-*")
				if err != nil {
					yield(StreamItem{}, fmt.Errorf("%w: spool report: %w", ErrFatal, err))
					return
				}
				defer func() {
					_ = tmpFile.Close()
					_ = os.Remove(tmpFile.Name())
				}()
				tee := io.TeeReader(br, tmpFile)
				doc, _, err = scanDocMetadata(ctx, tee, maxDepth)
				if err != nil {
					yield(StreamItem{}, err)
					return
				}
				if _, serr := tmpFile.Seek(0, io.SeekStart); serr != nil {
					yield(StreamItem{}, fmt.Errorf("%w: rewind spooled report: %w", ErrFatal, serr))
					return
				}
				passReader = tmpFile
			}
		}

		dec := json.NewDecoder(passReader)

		// Expect opening delimiter
		tok, err := dec.Token()
		if err != nil {
			yield(StreamItem{}, fmt.Errorf("%w: reading root token: %w", ErrFatal, err))
			return
		}

		recordCount := 0

		// Check if root is array (direct array of findings)
		if tok == json.Delim('[') {
			if maxDepth > 0 && 1 > maxDepth {
				yield(StreamItem{}, fmt.Errorf("%w (%d)", ErrMaxDepth, maxDepth))
				return
			}
			for dec.More() {
				if ctx.Err() != nil {
					yield(StreamItem{}, fmt.Errorf("%w: %w", ErrFatal, ctx.Err()))
					return
				}
				if maxRecords > 0 && recordCount >= maxRecords {
					yield(StreamItem{}, fmt.Errorf("%w (%d)", ErrMaxRecords, maxRecords))
					return
				}
				val, derr := decodeValueWithDepth(ctx, dec, 1, maxDepth)
				if derr != nil {
					yield(StreamItem{}, derr)
					return
				}
				rec, ok := val.(map[string]any)
				if !ok {
					if !yield(StreamItem{}, fmt.Errorf("decode record: expected object, got %T", val)) {
						return
					}
					continue
				}
				recordCount++
				if !yield(StreamItem{Rec: rec, Parent: map[string]any{}, Doc: doc}, nil) {
					return
				}
			}
			endTok, err := dec.Token()
			if err != nil || endTok != json.Delim(']') {
				yield(StreamItem{}, fmt.Errorf("%w: expected closing ']': %v", ErrFatal, err))
			}
			return
		}

		if tok != json.Delim('{') {
			yield(StreamItem{}, fmt.Errorf("%w: expected '{' or '[', got %v", ErrFatal, tok))
			return
		}
		if maxDepth > 0 && 1 > maxDepth {
			yield(StreamItem{}, fmt.Errorf("%w (%d)", ErrMaxDepth, maxDepth))
			return
		}

		// Helper to stream through matching segments
		streamWalk(ctx, dec, segments, 0, 1, doc, map[string]any{}, parentVar, &recordCount, maxRecords, maxDepth, yield)
	}
}

func peekFirstNonSpace(br *bufio.Reader) (byte, error) {
	for {
		b, err := br.Peek(1)
		if err != nil {
			return 0, err
		}
		switch b[0] {
		case ' ', '\t', '\r', '\n':
			_, _ = br.ReadByte()
		default:
			return b[0], nil
		}
	}
}

func scanDocMetadata(ctx context.Context, r io.Reader, maxDepth int) (map[string]any, bool, error) {
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil {
		return nil, false, fmt.Errorf("%w: reading root token: %w", ErrFatal, err)
	}
	if tok == json.Delim('[') {
		return make(map[string]any), true, nil
	}
	if tok != json.Delim('{') {
		return nil, false, fmt.Errorf("%w: expected '{' or '[', got %v", ErrFatal, tok)
	}
	if maxDepth > 0 && 1 > maxDepth {
		return nil, false, fmt.Errorf("%w (%d)", ErrMaxDepth, maxDepth)
	}
	doc := make(map[string]any)
	docBytes := 0
	for dec.More() {
		if ctx.Err() != nil {
			return nil, false, fmt.Errorf("%w: %w", ErrFatal, ctx.Err())
		}
		kt, err := dec.Token()
		if err != nil {
			return nil, false, fmt.Errorf("%w: %w", ErrFatal, err)
		}
		key, ok := kt.(string)
		if !ok {
			return nil, false, fmt.Errorf("%w: expected object key string, got %T", ErrFatal, kt)
		}
		vt, err := dec.Token()
		if err != nil {
			return nil, false, fmt.Errorf("%w: %w", ErrFatal, err)
		}
		if vt == json.Delim('{') || vt == json.Delim('[') {
			if err := skipCompoundRest(ctx, dec, vt.(json.Delim), 2, maxDepth); err != nil {
				return nil, false, err
			}
			continue
		}
		if vt == json.Delim('}') || vt == json.Delim(']') {
			return nil, false, fmt.Errorf("%w: unexpected delimiter %v", ErrFatal, vt)
		}
		size := len(key) + scalarSize(vt)
		if docBytes+size <= maxDocBytes {
			doc[key] = vt
			docBytes += size
		}
	}
	endTok, err := dec.Token()
	if err != nil || endTok != json.Delim('}') {
		return nil, false, fmt.Errorf("%w: expected closing '}': %v", ErrFatal, err)
	}
	return doc, false, nil
}

func scalarSize(v any) int {
	switch x := v.(type) {
	case string:
		return len(x)
	case json.Number:
		return len(x)
	default:
		return 8
	}
}

func skipValue(ctx context.Context, dec *json.Decoder, depth, maxDepth int) error {
	if ctx.Err() != nil {
		return fmt.Errorf("%w: %w", ErrFatal, ctx.Err())
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrFatal, err)
	}
	if d, ok := tok.(json.Delim); ok {
		if d == '{' || d == '[' {
			return skipCompoundRest(ctx, dec, d, depth+1, maxDepth)
		}
		return fmt.Errorf("%w: unexpected delimiter %v", ErrFatal, d)
	}
	return nil
}

func skipCompoundRest(ctx context.Context, dec *json.Decoder, open json.Delim, depth, maxDepth int) error {
	if maxDepth > 0 && depth > maxDepth {
		return fmt.Errorf("%w (%d)", ErrMaxDepth, maxDepth)
	}
	wantClose := json.Delim(']')
	isObj := open == '{'
	if isObj {
		wantClose = '}'
	}
	for dec.More() {
		if ctx.Err() != nil {
			return fmt.Errorf("%w: %w", ErrFatal, ctx.Err())
		}
		if isObj {
			kt, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%w: %w", ErrFatal, err)
			}
			if _, ok := kt.(string); !ok {
				return fmt.Errorf("%w: expected object key string, got %T", ErrFatal, kt)
			}
		}
		if err := skipValue(ctx, dec, depth, maxDepth); err != nil {
			return err
		}
	}
	endTok, err := dec.Token()
	if err != nil || endTok != wantClose {
		return fmt.Errorf("%w: expected closing %q: %v", ErrFatal, wantClose, err)
	}
	return nil
}

func decodeValueWithDepth(ctx context.Context, dec *json.Decoder, depth, maxDepth int) (any, error) {
	if ctx.Err() != nil {
		return nil, fmt.Errorf("%w: %w", ErrFatal, ctx.Err())
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFatal, err)
	}
	return decodeFromToken(ctx, dec, tok, depth, maxDepth)
}

func decodeFromToken(ctx context.Context, dec *json.Decoder, tok json.Token, depth, maxDepth int) (any, error) {
	d, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	depth++
	if maxDepth > 0 && depth > maxDepth {
		return nil, fmt.Errorf("%w (%d)", ErrMaxDepth, maxDepth)
	}
	switch d {
	case '{':
		m := make(map[string]any)
		for dec.More() {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("%w: %w", ErrFatal, ctx.Err())
			}
			kt, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrFatal, err)
			}
			key, ok := kt.(string)
			if !ok {
				return nil, fmt.Errorf("%w: expected object key string, got %T", ErrFatal, kt)
			}
			val, err := decodeValueWithDepth(ctx, dec, depth, maxDepth)
			if err != nil {
				return nil, err
			}
			m[key] = val
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim('}') {
			return nil, fmt.Errorf("%w: expected closing '}': %v", ErrFatal, err)
		}
		return m, nil
	case '[':
		list := make([]any, 0)
		for dec.More() {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("%w: %w", ErrFatal, ctx.Err())
			}
			val, err := decodeValueWithDepth(ctx, dec, depth, maxDepth)
			if err != nil {
				return nil, err
			}
			list = append(list, val)
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim(']') {
			return nil, fmt.Errorf("%w: expected closing ']': %v", ErrFatal, err)
		}
		return list, nil
	default:
		return nil, fmt.Errorf("%w: unexpected delimiter %v", ErrFatal, d)
	}
}

func streamWalk(
	ctx context.Context,
	dec *json.Decoder,
	segments []PathSegment,
	segIdx int,
	depth int,
	doc map[string]any,
	parent map[string]any,
	parentVar string,
	count *int,
	maxRecords, maxDepth int,
	yield func(StreamItem, error) bool,
) bool {
	if segIdx >= len(segments) {
		return true
	}

	targetSeg := segments[segIdx]

	if !targetSeg.IsArray {
		// We are inside an object, looking for targetSeg.Name
		for dec.More() {
			if ctx.Err() != nil {
				yield(StreamItem{}, fmt.Errorf("%w: %w", ErrFatal, ctx.Err()))
				return false
			}
			t, err := dec.Token()
			if err != nil {
				yield(StreamItem{}, fmt.Errorf("%w: %w", ErrFatal, err))
				return false
			}
			key, ok := t.(string)
			if !ok {
				yield(StreamItem{}, fmt.Errorf("%w: expected object key string, got %T", ErrFatal, t))
				return false
			}

			if key == targetSeg.Name {
				// Matched property
				if segIdx+1 < len(segments) && segments[segIdx+1].IsArray {
					// Next is array opening
					tok, err := dec.Token()
					if err != nil {
						yield(StreamItem{}, fmt.Errorf("%w: %w", ErrFatal, err))
						return false
					}
					if tok != json.Delim('[') {
						if d, isDelim := tok.(json.Delim); isDelim {
							if d == '{' {
								if serr := skipCompoundRest(ctx, dec, d, depth+1, maxDepth); serr != nil {
									yield(StreamItem{}, serr)
									return false
								}
							} else {
								yield(StreamItem{}, fmt.Errorf("%w: unexpected delimiter %v", ErrFatal, d))
								return false
							}
						}
						continue
					}
					arrDepth := depth + 1
					if maxDepth > 0 && arrDepth > maxDepth {
						yield(StreamItem{}, fmt.Errorf("%w (%d)", ErrMaxDepth, maxDepth))
						return false
					}

					// If this is the final array before records:
					if segIdx+2 >= len(segments) {
						// Each element is rec
						for dec.More() {
							if ctx.Err() != nil {
								yield(StreamItem{}, fmt.Errorf("%w: %w", ErrFatal, ctx.Err()))
								return false
							}
							if maxRecords > 0 && *count >= maxRecords {
								yield(StreamItem{}, fmt.Errorf("%w (%d)", ErrMaxRecords, maxRecords))
								return false
							}
							val, err := decodeValueWithDepth(ctx, dec, arrDepth, maxDepth)
							if err != nil {
								yield(StreamItem{}, err)
								return false
							}
							rec, ok := val.(map[string]any)
							if !ok {
								if !yield(StreamItem{}, fmt.Errorf("decode record: expected object, got %T", val)) {
									return false
								}
								continue
							}
							*count++
							if !yield(StreamItem{Rec: rec, Parent: parent, Doc: doc}, nil) {
								return false
							}
						}
						// Closing ']'
						endTok, err := dec.Token()
						if err != nil || endTok != json.Delim(']') {
							yield(StreamItem{}, fmt.Errorf("%w: expected closing ']': %v", ErrFatal, err))
							return false
						}
					} else {
						// Nested array (e.g. dependencies[*])
						for dec.More() {
							if ctx.Err() != nil {
								yield(StreamItem{}, fmt.Errorf("%w: %w", ErrFatal, ctx.Err()))
								return false
							}
							val, err := decodeValueWithDepth(ctx, dec, arrDepth, maxDepth)
							if err != nil {
								yield(StreamItem{}, err)
								return false
							}
							depObj, ok := val.(map[string]any)
							if !ok {
								if !yield(StreamItem{}, fmt.Errorf("decode parent: expected object, got %T", val)) {
									return false
								}
								continue
							}
							// Recurse into nested path inside depObj
							subPath := segments[segIdx+2:]
							if !streamFromMemoryObj(ctx, depObj, subPath, doc, depObj, parentVar, count, maxRecords, yield) {
								return false
							}
						}
						// Closing ']'
						endTok, err := dec.Token()
						if err != nil || endTok != json.Delim(']') {
							yield(StreamItem{}, fmt.Errorf("%w: expected closing ']': %v", ErrFatal, err))
							return false
						}
					}
				} else {
					// Next is non-array property, recurse
					tok, err := dec.Token()
					if err != nil {
						yield(StreamItem{}, fmt.Errorf("%w: %w", ErrFatal, err))
						return false
					}
					if tok == json.Delim('{') {
						if maxDepth > 0 && depth+1 > maxDepth {
							yield(StreamItem{}, fmt.Errorf("%w (%d)", ErrMaxDepth, maxDepth))
							return false
						}
						if !streamWalk(ctx, dec, segments, segIdx+1, depth+1, doc, parent, parentVar, count, maxRecords, maxDepth, yield) {
							return false
						}
					} else if d, isDelim := tok.(json.Delim); isDelim {
						if d == '[' {
							if serr := skipCompoundRest(ctx, dec, d, depth+1, maxDepth); serr != nil {
								yield(StreamItem{}, serr)
								return false
							}
						} else {
							yield(StreamItem{}, fmt.Errorf("%w: unexpected delimiter %v", ErrFatal, d))
							return false
						}
					}
				}
			} else {
				// Non-target property: skip at token level without allocating into any.
				if serr := skipValue(ctx, dec, depth, maxDepth); serr != nil {
					yield(StreamItem{}, serr)
					return false
				}
			}
		}
		// Read closing '}'
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim('}') {
			yield(StreamItem{}, fmt.Errorf("%w: expected closing '}': %v", ErrFatal, err))
			return false
		}
	}

	return true
}

func streamFromMemoryObj(
	ctx context.Context,
	obj map[string]any,
	segments []PathSegment,
	doc map[string]any,
	parent map[string]any,
	parentVar string,
	count *int,
	maxRecords int,
	yield func(StreamItem, error) bool,
) bool {
	if len(segments) == 0 {
		return true
	}

	target := segments[0]
	if target.IsArray {
		return true
	}
	val, exists := obj[target.Name]
	if !exists {
		return true
	}

	if len(segments) == 1 {
		rec, ok := val.(map[string]any)
		if !ok {
			return true
		}
		if ctx.Err() != nil {
			yield(StreamItem{}, fmt.Errorf("%w: %w", ErrFatal, ctx.Err()))
			return false
		}
		if maxRecords > 0 && *count >= maxRecords {
			yield(StreamItem{}, fmt.Errorf("%w (%d)", ErrMaxRecords, maxRecords))
			return false
		}
		*count++
		return yield(StreamItem{Rec: rec, Parent: parent, Doc: doc}, nil)
	}

	if segments[1].IsArray {
		list, ok := val.([]any)
		if !ok {
			return true
		}
		if len(segments) == 2 {
			for _, item := range list {
				if ctx.Err() != nil {
					yield(StreamItem{}, fmt.Errorf("%w: %w", ErrFatal, ctx.Err()))
					return false
				}
				if maxRecords > 0 && *count >= maxRecords {
					yield(StreamItem{}, fmt.Errorf("%w (%d)", ErrMaxRecords, maxRecords))
					return false
				}
				rec, ok := item.(map[string]any)
				if !ok {
					if !yield(StreamItem{}, fmt.Errorf("decode record: expected object, got %T", item)) {
						return false
					}
					continue
				}
				*count++
				if !yield(StreamItem{Rec: rec, Parent: parent, Doc: doc}, nil) {
					return false
				}
			}
			return true
		}
		// Deeper path remaining after this array: recurse into each element as the next parent.
		rest := segments[2:]
		for _, item := range list {
			if ctx.Err() != nil {
				yield(StreamItem{}, fmt.Errorf("%w: %w", ErrFatal, ctx.Err()))
				return false
			}
			subObj, ok := item.(map[string]any)
			if !ok {
				if !yield(StreamItem{}, fmt.Errorf("decode parent: expected object, got %T", item)) {
					return false
				}
				continue
			}
			if !streamFromMemoryObj(ctx, subObj, rest, doc, subObj, parentVar, count, maxRecords, yield) {
				return false
			}
		}
		return true
	}

	// Next segment is another object property: recurse preserving parent.
	if subObj, ok := val.(map[string]any); ok {
		return streamFromMemoryObj(ctx, subObj, segments[1:], doc, parent, parentVar, count, maxRecords, yield)
	}
	return true
}
