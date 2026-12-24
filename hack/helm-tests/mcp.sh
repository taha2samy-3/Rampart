#!/usr/bin/env bash
# Render tests of mcp.enabled (D242). helm template only: no cluster.
set -euo pipefail
CHART="${CHART:-deploy/helm/rampart}"
fail() { echo "FAIL: $*" >&2; exit 1; }
render() { helm template t "$CHART" --namespace rampart --show-only templates/deployment.yaml "$@"; }
env_of() { yq -o=json -I=0 "[.spec.template.spec.containers[] | select(.name == \"rampart\") | .env[] | select(.name == \"$1\") | .value] | .[0]"; }

out="$(render)"
[ "$(env_of RAMPART_MCP_ENABLED <<<"$out")" = '"false"' ] || fail "assistants may connect to the default installation"
echo "ok   off by default"

out="$(render --set mcp.enabled=true --set mcp.clientDocuments=false --set server.publicUrl=https://rampart.example.com)"
[ "$(env_of RAMPART_MCP_ENABLED <<<"$out")" = '"true"' ] || fail "mcp.enabled does not reach the server"
[ "$(env_of RAMPART_MCP_CLIENT_DOCUMENTS <<<"$out")" = '"false"' ] || fail "mcp.clientDocuments does not reach the server"
echo "ok   on, without documents"

refused() { # refused <what> <word of the reason> <helm arguments...>
  local what="$1" why="$2" said; shift 2
  if said="$(render "$@" 2>&1)"; then fail "$what accepted"; fi
  grep -qF "$why" <<<"$said" || fail "$what: the reason does not name $why: $said"
  echo "ok   $what refused"
}
refused "no public address" server.publicUrl --set mcp.enabled=true
refused "an address without TLS" server.publicUrl --set mcp.enabled=true --set server.publicUrl=http://rampart.example.com
refused "an unknown setting" mcp --set mcp.on=true
render --set mcp.enabled=true --set server.publicUrl=http://localhost:18080 >/dev/null || fail "localhost is refused"
echo "PASS: mcp"
