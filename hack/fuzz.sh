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

ran=0
for i in "${!targets[@]}"; do
  (( i % shards == shard )) || continue
  read -r pkg name <<<"${targets[$i]}"
  echo "== $pkg $name"
  go test "./internal/$pkg" -run '^$' -fuzz "^$name\$" -fuzztime "${FUZZTIME:-20s}"
  ran=$((ran + 1))
done
echo "shard $shard of $shards: $ran of ${#targets[@]} targets"
