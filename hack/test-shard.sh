#!/usr/bin/env bash
# Runs one shard of the top-level tests of some packages, so CI can spread a slow suite over parallel jobs.
#
#   hack/test-shard.sh <shard> <shards> <coverprofile> <package>...
#
# Every top-level test of the packages is listed (go test -list), sorted by package and name, and dealt out
# round-robin: test i goes to shard i % shards. The split depends only on the test names, so every job computes the
# same one, and a new test lands in some shard without anyone listing it. Extra go test flags come from
# GO_TEST_FLAGS. The coverage profiles of the packages are merged into <coverprofile>.
set -euo pipefail

shard=$1 shards=$2 cover=$3
shift 3
[[ $shard =~ ^[0-9]+$ && $shards =~ ^[0-9]+$ && $shard -lt $shards ]] || { echo "usage: $0 <shard> <shards> <coverprofile> <package>..." >&2; exit 2; }

declare -A mine
i=0
for pkg in "$@"; do
  # go test -list prints the test names, then "ok <pkg>"; only names that are Go identifiers starting with Test are kept.
  list=$(go test -list '^Test' "$pkg") || { echo "listing $pkg failed" >&2; exit 1; }
  names=$(printf '%s\n' "$list" | grep -E '^Test[A-Za-z0-9_]*$' | sort || true)
  if [[ -z "$names" ]]; then
    if [[ "${ALLOW_EMPTY_PACKAGE:-0}" == "1" ]]; then
      echo "warning: $pkg listed zero tests (allowed by ALLOW_EMPTY_PACKAGE=1)" >&2
      continue
    fi
    echo "listing $pkg produced zero tests" >&2
    exit 1
  fi
  while read -r name; do
    [[ -n "$name" ]] || continue
    if (( i % shards == shard )); then mine[$pkg]+="${mine[$pkg]:+|}$name"; fi
    i=$((i + 1))
  done <<< "$names"
done
(( i > 0 )) || { echo "no tests listed across all packages" >&2; exit 1; }
echo "shard $shard of $shards: $i tests in all"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
status=0
n=0
for pkg in "$@"; do
  [[ -n ${mine[$pkg]:-} ]] || continue
  n=$((n + 1))
  echo "::group::$pkg ($(tr '|' '\n' <<<"${mine[$pkg]}" | wc -l) tests)"
  tr '|' '\n' <<<"${mine[$pkg]}"
  echo "::endgroup::"
  # shellcheck disable=SC2086 # GO_TEST_FLAGS is a list of flags
  go test ${GO_TEST_FLAGS:-} -coverprofile="$tmp/$n.out" -run "^(${mine[$pkg]})\$" "$pkg" || status=1
done

echo "mode: atomic" >"$cover"
for f in "$tmp"/*.out; do
  [[ -e $f ]] && tail -n +2 "$f" >>"$cover"
done
exit $status
