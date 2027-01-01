#!/usr/bin/env bash
# Fuzz the parsers of untrusted input (D184), each target for FUZZTIME (20s by default).
#
#   hack/fuzz.sh [<shard> <shards>]
#
# With a shard, target i runs in shard i % shards, so CI can spread the targets over parallel jobs.
set -euo pipefail
shard=${1:-0} shards=${2:-1}
[[ $shard =~ ^[0-9]+$ && $shards =~ ^[0-9]+$ && $shard -lt $shards ]] || { echo "usage: $0 [<shard> <shards>]" >&2; exit 2; }

targets=(
  "domain FuzzCheckProof"
  "domain FuzzParseAndScoreCVSS"
  "domain FuzzReleaseMatch"
  "domain FuzzCheckReportIngestObject"
  "domain FuzzCodeownersMatch"
  "domain FuzzNoteMentions"
  "query/grammar FuzzParse"
  "query/sqlbuilder FuzzBuildFindingQuery"
  "query/sqlbuilder FuzzCursor"
  "registry FuzzPackageOfPurl"
  "registry FuzzOutdated"
  "ingest FuzzFederationToken"
  "auth FuzzSAMLACSNeverSignsInUnsigned"
  "integrations/declarative FuzzEscapeComponent"
)

out=$(mktemp)
trap 'rm -f "$out"' EXIT
fuzz() { go test "./internal/$1" -run '^$' -fuzz "^$2\$" -fuzztime "${FUZZTIME:-20s}" 2>&1 | tee "$out"; }
# go test sometimes reports the end of -fuzztime itself as a failure, "context deadline exceeded" with no input
# (golang/go#75804). An input that fails is always written out, and is never tried again here.
only_deadline() { grep -q '^ *context deadline exceeded$' "$out" && ! grep -qE 'Failing input|testdata/fuzz' "$out"; }

ran=0
for i in "${!targets[@]}"; do
  (( i % shards == shard )) || continue
  read -r pkg name <<<"${targets[$i]}"
  echo "== $pkg $name"
  if ! fuzz "$pkg" "$name"; then
    only_deadline || exit 1
    echo "== again: the time ran out inside a worker, and no input failed"
    fuzz "$pkg" "$name"
  fi
  ran=$((ran + 1))
done
echo "shard $shard of $shards: $ran of ${#targets[@]} targets"
