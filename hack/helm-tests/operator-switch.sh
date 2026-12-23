#!/usr/bin/env bash
# Render tests of operator.enabled and operator.mode (D206). helm template only: no cluster.
set -euo pipefail
CHART="${CHART:-deploy/helm/rampart}"
fail() { echo "FAIL: $*" >&2; exit 1; }
render() { helm template t "$CHART" --namespace rampart --show-only templates/deployment.yaml "$@"; }
mode() { render "$@" | grep -A1 'name: RAMPART_OPERATOR_MODE' | sed -n 's/.*value: "\(.*\)"/\1/p'; }
token() { render "$@" | sed -n 's/.*automountServiceAccountToken: //p'; }
check() { # check <mode> <token> <what> <helm arguments...>
  local m="$1" t="$2" what="$3"; shift 3
  [ "$(mode "$@")" = "$m" ] || fail "$what: mode '$(mode "$@")', want '$m'"
  [ "$(token "$@")" = "$t" ] || fail "$what: token '$(token "$@")', want '$t'"
  echo "ok   $what"
}

check auto true "the default runs the operator"
check on true "mode on" --set operator.mode=on
check off true "mode off" --set-string operator.mode=off
# A pod without a token cannot run the operator: with the mode left at auto the server used to exit at start.
check off false "enabled=false switches it off" --set operator.enabled=false
check off false "enabled=false with mode off" --set operator.enabled=false --set-string operator.mode=off
if out="$(render --set operator.enabled=false --set operator.mode=on 2>&1)"; then fail "enabled=false with mode=on accepted"; fi
grep -q 'operator.mode is on and operator.enabled is false' <<<"$out" || fail "the refusal does not say why: $out"
echo "ok   enabled=false with mode=on refused"
echo "PASS: operator switch"
