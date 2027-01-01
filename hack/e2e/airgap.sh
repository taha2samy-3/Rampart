#!/usr/bin/env bash
# The air-gapped profile on a throwaway kind cluster (H12, D196). It runs in CI.
#
# Installs the chart with values-airgap.yaml and no kubeApiCidrs, so the chart reads the API's addresses from the
# cluster at install. Then it shows that the operator still reaches the Kubernetes API through the policy, the feeds
# are configured for egress deny, the pod reaches what is in the cluster, and the pod does not reach the internet
# (while a pod outside the release does: the refusal comes from the policy, not from the runner).
#
# It refuses to run unless the current kubectl context is a local kind cluster.
# Required: IMAGE_REPO and IMAGE_TAG (the image already loaded into kind).
set -euo pipefail
# shellcheck source=hack/e2e/lib.sh
. "$(dirname "$0")/lib.sh"

: "${IMAGE_REPO:?set IMAGE_REPO}" "${IMAGE_TAG:?set IMAGE_TAG}"
NS=rampart-airgap
REL=rampart
CHART="$(cd "$(dirname "$0")/../.." && pwd)/deploy/helm/rampart"
PROBE_IMAGE="busybox:1.36.1"
OUTSIDE=1.1.1.1

# --- safety guard -------------------------------------------------------------------------------
ctx="$(kubectl config current-context)"
server="$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')"
case "$ctx" in kind-*) ;; *) echo "refusing to run on context '$ctx': this test only runs on a kind cluster" >&2; exit 2 ;; esac
case "$server" in https://127.0.0.1:*|https://localhost:*|https://\[::1\]:*) ;; *) echo "refusing to run against '$server': not a local API server" >&2; exit 2 ;; esac

log() { printf '\n=== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
assert_eq() { [ "$1" = "$2" ] || fail "$3: got '$1', want '$2'"; }

dump() {
  echo; echo "##### diagnostics #####"
  kubectl get all,jobs,pvc,networkpolicies,clusters.postgresql.cnpg.io -A 2>&1 | tail -60 || true
  kubectl -n "$NS" get networkpolicy -o yaml 2>&1 | tail -120 || true
  kubectl -n "$NS" describe pods 2>&1 | tail -120 || true
  kubectl -n "$NS" logs -l "app.kubernetes.io/name=rampart,app.kubernetes.io/instance=$REL" --all-containers --tail=80 2>&1 || true
  kubectl -n "$NS" get events --sort-by=.lastTimestamp 2>&1 | tail -40 || true
}
trap '[ "$?" -eq 0 ] || dump' EXIT   # EXIT, not ERR: fail exits, and subshells do not inherit ERR

wait_until() { # wait_until <seconds> <description> <command...>
  local t=$1 d=$2; shift 2
  for _ in $(seq 1 "$t"); do if "$@" >/dev/null 2>&1; then return 0; fi; sleep 1; done
  fail "timed out waiting for: $d"
}

log "Install the CloudNativePG operator (the chart's bundled database needs it)"
retry helm repo add cnpg https://cloudnative-pg.github.io/charts >/dev/null
retry helm repo update cnpg >/dev/null
chart="$(fetch_chart cnpg/cloudnative-pg "${CNPG_CHART_VERSION:-0.30.0}")"
helm upgrade --install cnpg "$chart" --namespace cnpg-system --create-namespace --wait --timeout 5m  # pinned: operator 1.31.0 (D183)

log "helm install with the air-gapped profile and no kubeApiCidrs (the chart reads the API's addresses)"
retry helm dependency update "$CHART"
helm install "$REL" "$CHART" --namespace "$NS" --create-namespace -f "$CHART/values-airgap.yaml" \
  --set "image.repository=$IMAGE_REPO" --set "image.tag=$IMAGE_TAG" --set image.pullPolicy=Never \
  --set database.cnpg.instances=1 --set database.cnpg.storage.size=1Gi --set seaweedfs.persistence.size=1Gi \
  --wait --wait-for-jobs --timeout 10m
kubectl -n "$NS" rollout status "deploy/$REL" --timeout=180s

log "The policy names the API's addresses, read from the cluster"
want="$(kubectl get endpointslices -n default -l kubernetes.io/service-name=kubernetes -o jsonpath='{.items[*].endpoints[*].addresses[*]}')"
[ -n "$want" ] || fail "the cluster lists no address of the kubernetes Service"
blocks="$(kubectl -n "$NS" get networkpolicy "$REL-allow" -o jsonpath='{.spec.egress[*].to[*].ipBlock.cidr}')"
for a in $want; do
  case " $blocks " in *" $a/32 "*|*" $a/128 "*) ;; *) fail "the policy lacks the API address $a (ipBlocks: $blocks)" ;; esac
done
case " $blocks " in *" 0.0.0.0/0 "*) fail "an open ipBlock in the air-gapped profile" ;; esac
n="$(kubectl -n "$NS" get networkpolicy "$REL-allow" -o json | python3 -c 'import json,sys; print(sum(1 for r in json.load(sys.stdin)["spec"]["egress"] if not r.get("to")))')"
assert_eq "$n" "0" "egress rules without a destination"

log "The operator reaches the API through the policy: a Tenant and the ClusterFeed become Ready"
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: Tenant
metadata: {name: airgap}
spec: {displayName: "Air-gapped", namespaces: ["airgap-team"]}
YAML
kubectl wait --for=condition=Ready tenant/airgap --timeout=180s
kubectl get namespace airgap-team >/dev/null || fail "the operator did not create the tenant namespace"
kubectl wait --for=condition=Ready clusterfeed/default --timeout=120s
assert_eq "$(kubectl get clusterfeed default -o jsonpath='{.spec.egress}')" "deny" "the ClusterFeed's egress"

log "Network probes from inside the Rampart pod (an ephemeral container shares the pod's network)"
pod="$(kubectl -n "$NS" get pod -l "app.kubernetes.io/name=rampart,app.kubernetes.io/instance=$REL,app.kubernetes.io/component!=migrate" -o jsonpath='{.items[0].metadata.name}')"
[ -n "$pod" ] || fail "no Rampart pod"
custom="$(mktemp)"
printf '%s' '{"securityContext":{"runAsUser":65534,"runAsGroup":65534,"runAsNonRoot":true,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}' > "$custom"

# probe <name> <shell command>: prints the exit code of the command, run in the Rampart pod. The name is the ephemeral
# container's, so it must be new each time: callers run this in a subshell, where a counter would never advance, and
# a second container of the same name is refused and leaves the first one's exit code to be read as its own.
probe() {
  local name="probe-$1" code=""
  kubectl -n "$NS" debug "$pod" -c "$name" --image="$PROBE_IMAGE" --profile=general --custom="$custom" -- sh -c "$2" >/dev/null ||
    fail "probe '$1' was not created"
  for _ in $(seq 1 90); do
    code="$(kubectl -n "$NS" get pod "$pod" -o jsonpath="{.status.ephemeralContainerStatuses[?(@.name==\"$name\")].state.terminated.exitCode}")"
    [ -n "$code" ] && break
    sleep 1
  done
  [ -n "$code" ] || fail "probe '$1' did not finish"
  echo "$code"
}

objectstore="$REL-objectstore.$NS.svc.cluster.local"
api_addr="${want%% *}"
# A probe that did not finish exits the script: an empty code must never count as "refused".
code="$(probe "dns" "nslookup $objectstore")" || exit 1
assert_eq "$code" "0" "the pod resolves names in the cluster"
code="$(probe "objectstore" "nc -z -w 5 $objectstore 8333")" || exit 1
assert_eq "$code" "0" "the pod reaches the object store (8333)"
code="$(probe "api" "nc -z -w 5 $api_addr 6443")" || exit 1
assert_eq "$code" "0" "the pod reaches the Kubernetes API at $api_addr:6443"
for port in 443 80; do
  code="$(probe "internet-$port" "nc -z -w 5 $OUTSIDE $port")" || exit 1
  case "$code" in ''|*[!0-9]*) fail "probe internet-$port gave no exit code" ;; 0) fail "the pod reached $OUTSIDE:$port through the air-gapped policy" ;; esac
done

log "Control: a pod outside the release reaches $OUTSIDE:443, so the refusal above is the policy's"
kubectl create namespace airgap-control >/dev/null
kubectl -n airgap-control run control --image="$PROBE_IMAGE" --restart=Never -- sh -c "nc -z -w 10 $OUTSIDE 443"
wait_until 120 "the control pod finishes" sh -c "kubectl -n airgap-control get pod control -o jsonpath='{.status.phase}' | grep -qE 'Succeeded|Failed'"
assert_eq "$(kubectl -n airgap-control get pod control -o jsonpath='{.status.phase}')" "Succeeded" "the control pod's reach to $OUTSIDE:443 (the runner has no internet?)"

log "Air-gapped profile: all checks passed"
