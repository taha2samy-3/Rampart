#!/usr/bin/env bash
# Render tests of the collector's permissions (D236). helm template only: no cluster.
set -euo pipefail
CHART="${CHART:-deploy/helm/rampart}"
fail() { echo "FAIL: $*" >&2; exit 1; }
render() { helm template t "$CHART" --namespace rampart --show-only templates/rbac.yaml "$@"; }
rules() { render "$@" | yq -o=json -I=0 'select(.kind == "ClusterRole" and .metadata.name == "t-rampart-collector") | .rules'; }
reports=(--set collector.enabled=true --set 'collector.reports[0].group=reports.example.com' --set 'collector.reports[0].resources={vulnerabilityreports,auditreports}')

[ -z "$(rules)" ] || fail "the default installation may read reports across namespaces"
echo "ok   off by default"

got="$(rules "${reports[@]}")"
grep -qF '{"apiGroups":["reports.example.com"],"resources":["vulnerabilityreports","auditreports"],"verbs":["get","list"]}' <<<"$got" || fail "the reports are not in the role: $got"
grep -qF '{"apiGroups":["apps"],"resources":["deployments","replicasets","statefulsets","daemonsets"],"verbs":["get"]}' <<<"$got" || fail "the workloads are not in the role: $got"
[ "$(yq -p=json '[.[].verbs[]] | unique | join(",")' <<<"$got")" = "get,list" ] || fail "the collector may do more than read: $got"
if grep -qE 'secrets|configmaps' <<<"$got"; then fail "the collector may read Secrets or ConfigMaps: $got"; fi
if grep -qF '"resources":["pods"],"verbs":["list"]' <<<"$got"; then fail "the collector may list pods without collector.runningImages: $got"; fi
echo "ok   reads what is listed, and only reads"

got="$(rules --set collector.enabled=true --set collector.runningImages=true)"
grep -qF '{"apiGroups":[""],"resources":["pods"],"verbs":["list"]}' <<<"$got" || fail "the pods are not in the role: $got"
if grep -qE 'pods/|secrets|configmaps' <<<"$got"; then fail "the collector may do more with pods than list them: $got"; fi
[ -z "$(rules --set collector.runningImages=true)" ] || fail "the pods may be listed although the collector is off"
echo "ok   lists pods only when it is asked to (D238)"

token() { helm template t "$CHART" --namespace rampart --show-only templates/deployment.yaml "$@" | sed -n 's/.*automountServiceAccountToken: //p'; }
[ "$(token --set operator.enabled=false)" = false ] || fail "a token without the operator and the collector"
[ "$(token --set operator.enabled=false --set collector.enabled=true)" = true ] || fail "the collector has no token"
echo "ok   the pod has a token when the collector needs one"

refused() { # refused <what> <helm arguments...>
  local what="$1"; shift
  if render --set collector.enabled=true "$@" >/dev/null 2>&1; then fail "$what accepted"; fi
  echo "ok   $what refused"
}
refused "the reports of a group of Kubernetes" --set 'collector.reports[0].group=rbac.authorization.k8s.io' --set 'collector.reports[0].resources={roles}'
refused "the core group as reports" --set 'collector.reports[0].group=' --set 'collector.reports[0].resources={secrets}'
refused "every resource of a group" --set 'collector.reports[0].group=reports.example.com' --set 'collector.reports[0].resources={*}'
refused "Secrets as a workload" --set 'collector.workloads[0].group=' --set 'collector.workloads[0].resources={secrets}'
echo "PASS: collector permissions"
