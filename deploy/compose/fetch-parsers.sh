#!/usr/bin/env bash
# Puts the default parsers where this quick start reads them: ./parsers (the manifests, RAMPART_PARSERS_DIR) and ./wasm (the
# modules, RAMPART_WASM_DIR). Rampart holds no parser: they come from the two parser repositories.
#
#   ./fetch-parsers.sh                                    # clones pinned commits from .github/parser-modules.env, builds the modules
#   ./fetch-parsers.sh ~/src/parsers ~/src/sbom-parsers   # uses checkouts you already have (dev option)
#
# It needs git (to clone) and Go (to build the modules). By default, commits are read from .github/parser-modules.env;
# PARSERS_REF and SBOM_PARSERS_REF override them explicitly for development. Script-managed files are tracked in
# .parsers-managed.txt so refreshes never delete locally added parsers or leave a partial installation on failure.
# Note: matching commit SHAs ensures reproducibility with CI pins, not cryptographic signature verification.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
pins="$root/.github/parser-modules.env"
read_pin() {
  local key="$1"
  awk -F= -v k="$key" '$1 == k { print $2; exit }' "$pins" | tr -d '[:space:]'
}
parsers_repo=$(read_pin PARSERS_REPO)
sbom_repo=$(read_pin SBOM_PARSERS_REPO)
parsers_ref=${PARSERS_REF:-$(read_pin PARSERS_REF)}
sbom_ref=${SBOM_PARSERS_REF:-$(read_pin SBOM_PARSERS_REF)}
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT

clone_pinned() {
  local repo="$1" ref="$2" dest="$3"
  [[ -n "$repo" && -n "$ref" ]] || { echo "ERROR: missing repo or ref pin for $dest" >&2; exit 1; }
  mkdir -p "$dest"
  git -C "$dest" init --quiet
  git -C "$dest" remote add origin "https://github.com/${repo}.git"
  git -C "$dest" fetch --quiet --depth 1 origin "$ref"
  git -C "$dest" checkout --quiet --detach FETCH_HEAD
  if [[ "$ref" =~ ^[0-9a-f]{40}$ ]]; then
    local got
    got=$(git -C "$dest" rev-parse HEAD)
    [[ "$got" == "$ref" ]] || { echo "ERROR: $repo checked out $got, expected pinned commit $ref" >&2; exit 1; }
  fi
}

parsers=${1:-}; sbom=${2:-}
[[ -n "$parsers" ]] || { clone_pinned "$parsers_repo" "$parsers_ref" "$work/parsers"; parsers=$work/parsers; }
[[ -n "$sbom" ]] || { clone_pinned "$sbom_repo" "$sbom_ref" "$work/sbom-parsers"; sbom=$work/sbom-parsers; }
parsers=$(cd "$parsers" && pwd); sbom=$(cd "$sbom" && pwd)

modules=$(OUT="$work/wasm" "$root/hack/test-modules.sh" "$parsers" "$sbom")

# Stage and validate complete manifest/module pairs before touching the live directories.
stage_parsers="$work/stage/parsers"
stage_wasm="$work/stage/wasm"
new_manifest="$work/managed.new"
mkdir -p "$stage_parsers" "$stage_wasm"
: > "$new_manifest"

for f in "$parsers"/wasm/*/parser.yaml "$sbom"/wasm/*/parser.yaml; do
  [[ -f "$f" ]] || continue
  name=$(basename "$(dirname "$f")")
  wasm_src="$modules/$name/parser.wasm"
  [[ -s "$wasm_src" ]] || { echo "ERROR: parser $name has manifest $f but no built module at $wasm_src" >&2; exit 1; }
  cp "$f" "$stage_parsers/$name.yaml"
  mkdir -p "$stage_wasm/$name"
  cp "$wasm_src" "$stage_wasm/$name/parser.wasm"
  printf 'parsers/%s.yaml\nwasm/%s/parser.wasm\n' "$name" "$name" >> "$new_manifest"
done
[[ -s "$new_manifest" ]] || { echo "ERROR: no parser manifests/modules were staged" >&2; exit 1; }
sort -u "$new_manifest" -o "$new_manifest"

# Atomically install staged files, preserving any user-added files outside the managed manifest.
mkdir -p "$here/parsers" "$here/wasm"
while IFS= read -r rel; do
  dst="$here/$rel"
  mkdir -p "$(dirname "$dst")"
  tmp="${dst}.tmp.$$"
  cp "$work/stage/$rel" "$tmp"
  mv "$tmp" "$dst"
done < "$new_manifest"

# Remove previously script-managed files that are no longer part of the new set.
managed="$here/.parsers-managed.txt"
if [[ -f "$managed" ]]; then
  while IFS= read -r old; do
    [[ -n "$old" ]] || continue
    case "$old" in
      parsers/*|wasm/*) ;;
      *) continue ;;
    esac
    if ! grep -qxF -- "$old" "$new_manifest"; then
      rm -f "$here/$old"
      rmdir "$(dirname "$here/$old")" 2>/dev/null || true
    fi
  done < "$managed"
fi
mv "$new_manifest" "$managed"

echo "parsers: $(find "$here/parsers" -name '*.yaml' | wc -l) manifests in deploy/compose/parsers, $(find "$here/wasm" -name parser.wasm | wc -l) modules in deploy/compose/wasm"
