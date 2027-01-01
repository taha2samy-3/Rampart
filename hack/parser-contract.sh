#!/usr/bin/env bash
# The files that the parser repositories share with this one are the same, apart from the import path (docs/16 D223).
#   hack/parser-contract.sh <parsers checkout> <sbom-parsers checkout>
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: $0 <parsers checkout> <sbom-parsers checkout>" >&2; exit 2; }
cd "$(dirname "$0")/.."
differ=0
same() { # <file of this repository> <the copy>
  [ -f "$2" ] || { echo "missing: $2, the copy of $1" >&2; differ=1; return; }
  local imports='s#"github\.com/rampart-aspm/[a-z-]*/pkg/#"rampart/internal/#'
  diff -u --label "$1" --label "$2" "$1" <(sed "$imports" "$2") >&2 || differ=1
}
for f in contract enums id location; do same "internal/domain/$f.go" "$1/pkg/domain/$f.go"; done
for checkout in "$1" "$2"; do same internal/normalize/normalize.go "$checkout/pkg/normalize/normalize.go"; done
# A copy of anything else would drift unseen.
extra="$(cd "$1/pkg" && find domain normalize -name '*.go' ! -name '*_test.go' | grep -vxE 'domain/(contract|enums|id|location)\.go|normalize/normalize\.go' || true)
$(cd "$2/pkg" && find . -name '*.go' ! -name '*_test.go' | sed 's#^\./##' | grep -vx 'normalize/normalize\.go' || true)"
extra="$(sed '/^$/d' <<<"$extra")"
[ -z "$extra" ] || { echo "not compared with anything here: $extra" >&2; differ=1; }
[ "$differ" -eq 0 ] || { echo "The parsers' copies differ from this repository. Change both, then move the pins in .github/parser-modules.env." >&2; exit 1; }
echo "the parsers' copies are the same"
