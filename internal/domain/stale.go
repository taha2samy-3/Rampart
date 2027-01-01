package domain

import "errors"

// ErrStaleFindings: some findings were changed by somebody since they were read, so what was computed for them was not stored.
var ErrStaleFindings = errors.New("findings changed since they were read")
