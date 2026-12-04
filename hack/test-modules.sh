#!/usr/bin/env bash
# Builds the WASM parser modules that the Go tests run, from the two parser repositories, and prints the directory they are in.
# Rampart holds no parser: its tests install the default manifests from internal/testdata/parsers and run the modules these
# repositories build, with the command their own CI uses.
#
#   export RAMPART_WASM_DIR=$(hack/test-modules.sh)                       # ../parsers and ../sbom-parsers
#   export RAMPART_WASM_DIR=$(hack/test-modules.sh ~/src/parsers ~/src/sbom-parsers)
#
# OUT overrides the output directory (default .cache/wasm under this repository). A module is rebuilt when the source it was built
# from changed: the repository's commit, or the content of its uncommitted Go files (kept in <out>/<name>/.source). File times are
# not used: a checkout or a pull can leave a module newer than its changed source, and the tests then ran a stale module
# (docs/52 section 8: semgrep, 2026-11-26). Progress goes to stderr, so the printed directory is the only thing on stdout.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
parsers=$(cd "${1:-$here/../parsers}" && pwd)
sbom=$(cd "${2:-$here/../sbom-parsers}" && pwd)
out=${OUT:-$here/.cache/wasm}
mkdir -p "$out"

build() { # build <repository> <module directory name>
  local repo=$1 name=$2 dir="$1/wasm/$2" target="$out/$2/parser.wasm"
  [[ -f "$dir/main.go" ]] || return 0
  local stamp="$out/$name/.source" want
  want=$(source_key "$repo")
  if [[ -f "$target" && -f "$stamp" && "$(cat "$stamp")" == "$want" ]]; then
    return 0
  fi
  mkdir -p "$out/$name"
  echo "building $name" >&2
  (cd "$dir" && GOOS=wasip1 GOARCH=wasm go build -trimpath -ldflags="-s -w" -o "$target" .)
  printf '%s' "$want" > "$stamp"
}

# source_key names the source a repository holds now: its commit and a hash of its uncommitted Go sources and module files.
source_key() {
  local repo=$1 head dirty
  head=$(git -C "$repo" rev-parse HEAD 2>/dev/null || echo "no-git")
  dirty=$(cd "$repo" && git status --porcelain -- '*.go' go.mod go.sum 2>/dev/null | awk '{print $NF}' | sort | xargs -r sha256sum 2>/dev/null | sha256sum | cut -c1-16)
  echo "$head-$dirty"
}

for d in "$parsers"/wasm/*/; do build "$parsers" "$(basename "$d")"; done
for d in "$sbom"/wasm/*/; do build "$sbom" "$(basename "$d")"; done
echo "$out"
