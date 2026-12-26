#!/usr/bin/env bash
# Render tests of the switches of the parsers with the modules delivered (D266). helm template only: no cluster.
set -euo pipefail
CHART="${CHART:-deploy/helm/rampart}"
fail() { echo "FAIL: $*" >&2; exit 1; }
render() { helm template t "$CHART" --namespace rampart "$@"; }
digests() { yq -o=json -I=0 'select(.kind == "ConfigMap" and .metadata.name == "*-wasm-digests") | .data["digests.json"]' | jq -r 'fromjson | keys | join(" ")' 2>/dev/null; }
none() { echo "--set parsers.modules.$1.image= --set parsers.modules.$1.sha256="; }

for file in values-parsers-v1.yaml values-parsers-v1-init.yaml; do
  v=(-f "$CHART/$file")
  all="$(render "${v[@]}" | digests)"
  [[ " $all " == *" eslint "* && " $all " == *" sbom-syft "* ]] || fail "$file: not every module: $all"

  # shellcheck disable=SC2046
  if out="$(render "${v[@]}" $(none eslint) 2>&1)"; then fail "$file: a parser that is on has no module"; fi
  grep -q 'parsers.modules.eslint.* is required' <<<"$out" || fail "$file: $out"

  # shellcheck disable=SC2046
  out="$(render "${v[@]}" $(none eslint) --set parsers.defaultParsers.eslint.enabled=false $(none sbom-syft) --set sbomParsers.defaultSBOMParsers.syft.enabled=false)"
  got="$(digests <<<"$out")"
  want="$(tr ' ' '\n' <<<"$all" | grep -vxE 'eslint|sbom-syft' | paste -sd' ')"
  [ "$got" = "$want" ] || fail "$file: got $got"
  if grep -qE 'fetch "eslint"|name: wasm-eslint|parsers/eslint@' <<<"$out"; then fail "$file: the pod still asks for a module of a parser that is off"; fi

  # A module that is named is delivered even so: a resource of one's own can use it.
  [ "$(render "${v[@]}" --set parsers.defaultParsers.eslint.enabled=false | digests)" = "$all" ] || fail "$file: a named module was left out"
  echo "ok   $file"
done
