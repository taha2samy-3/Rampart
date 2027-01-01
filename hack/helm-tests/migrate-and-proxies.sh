#!/usr/bin/env bash
# Render tests of the migrate Job's limits and of server.trustedProxies (D271). helm template only: no cluster.
set -euo pipefail
CHART="${CHART:-deploy/helm/rampart}"
fail() { echo "FAIL: $*" >&2; exit 1; }
job() { helm template t "$CHART" --namespace rampart --show-only templates/migrate-job.yaml "$@" | yq -o=json -I=0 '[.spec.backoffLimit, .spec.activeDeadlineSeconds]'; }
proxies() { helm template t "$CHART" --namespace rampart --show-only templates/deployment.yaml "$@" | yq '[.spec.template.spec.containers[] | select(.name == "rampart") | .env[] | select(.name == "RAMPART_SERVER_TRUSTED_PROXIES") | .value] | .[0] // "none"'; }

[ "$(job)" = "[10,3600]" ] || fail "defaults: $(job)"
[ "$(job --is-upgrade)" = "[10,3600]" ] || fail "defaults of an upgrade: $(job --is-upgrade)"
[ "$(job --set migrate.backoffLimit=0 --set migrate.activeDeadlineSeconds=0)" = "[0,null]" ] || fail "no retry and no deadline cannot be chosen"
echo "ok   the migrate Job's limits"

[ "$(proxies)" = none ] || fail "a proxy is trusted by default"
[ "$(proxies --set 'server.trustedProxies={10.0.0.0/8,fd00::/8}')" = "10.0.0.0/8,fd00::/8" ] || fail "server.trustedProxies does not reach the server"
echo "ok   trusted proxies"

refused() { # refused <what> <helm arguments...>
  local what="$1"; shift
  if helm template t "$CHART" --namespace rampart "$@" >/dev/null 2>&1; then fail "$what accepted"; fi
  echo "ok   $what refused"
}
refused "a proxy that is no CIDR" --set 'server.trustedProxies={ingress}'
refused "a negative deadline" --set migrate.activeDeadlineSeconds=-1
refused "an unknown setting of the Job" --set migrate.retries=3
echo "PASS: migrate Job and trusted proxies"
