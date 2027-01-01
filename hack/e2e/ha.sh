#!/usr/bin/env bash
# The high-availability profile (values-ha.yaml) on a cluster of three workers in three zones (docs/16 D217). It runs in CI.
#
#   1. The replicas and the database instances are on different nodes.
#   2. A node is drained, as for maintenance: no request fails. When it holds the database primary, another instance takes over
#      first, which takes some seconds.
#   3. The node of the database primary is cut off without warning: the service comes back by itself, and nothing that was
#      written is lost.
#
# A pod inside the cluster reads the API several times a second for the whole run, and its log says how long an outage was.
#
# Like kind.sh, it refuses to run against anything that is not a local kind cluster.
# Required: IMAGE_REPO and IMAGE_TAG (the image already loaded into kind).
set -euo pipefail
# shellcheck source=hack/e2e/lib.sh
. "$(dirname "$0")/lib.sh"

: "${IMAGE_REPO:?set IMAGE_REPO}" "${IMAGE_TAG:?set IMAGE_TAG}"
NS=rampart-system
REL=rampart
CHART="$(cd "$(dirname "$0")/../.." && pwd)/deploy/helm/rampart"
TEAM_NS=ha-team
PROBE_IMAGE=curlimages/curl:8.10.1
# The longest outage accepted when a node dies. Kubernetes waits 40 s before it calls a silent node lost, and the database
# fails over after that.
MAX_OUTAGE="${MAX_OUTAGE:-180}"
# The longest gap accepted when the primary's node is drained: PostgreSQL stops, and another instance is promoted.
MAX_HANDOVER="${MAX_HANDOVER:-30}"

ctx="$(kubectl config current-context)"
server="$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')"
case "$ctx" in kind-*) ;; *) echo "refusing to run on context '$ctx': this test only runs on a kind cluster" >&2; exit 2 ;; esac
case "$server" in https://127.0.0.1:*|https://localhost:*|https://\[::1\]:*) ;; *) echo "refusing to run against '$server': not a local API server" >&2; exit 2 ;; esac

log() { printf '\n=== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
assert_eq() { [ "$1" = "$2" ] || fail "$3: got '$1', want '$2'"; }
wait_until() { # wait_until <seconds> <description> <command...>
  local end=$(( $(date +%s) + $1 )) d=$2; shift 2
  while [ "$(date +%s)" -lt "$end" ]; do if "$@" >/dev/null 2>&1; then return 0; fi; sleep 1; done
  fail "timed out waiting for: $d"
}
dump() {
  code=$?
  [ "$code" = 0 ] && return
  echo; echo "##### diagnostics #####"
  kubectl get nodes -o wide || true
  kubectl -n "$NS" get pods,pdb,clusters.postgresql.cnpg.io -o wide || true
  kubectl -n "$NS" logs -l app.kubernetes.io/name=rampart --all-containers --prefix --tail=40 || true
  kubectl -n cnpg-system get pods,lease -o wide || true
  kubectl -n cnpg-system logs -l app.kubernetes.io/name=cloudnative-pg --prefix --tail=60 || true
  kubectl -n "$NS" logs prober --tail=40 || true
  kubectl -n "$NS" get events --sort-by=.lastTimestamp | tail -40 || true
}
trap dump EXIT

app="app.kubernetes.io/name=rampart,app.kubernetes.io/instance=$REL,app.kubernetes.io/component!=migrate"
nodes_of() { kubectl -n "$NS" get pods -l "$1" --field-selector=status.phase=Running -o jsonpath='{range .items[*]}{.spec.nodeName}{"\n"}{end}' | sort -u; }
primary() { kubectl -n "$NS" get cluster.postgresql.cnpg.io "$REL-postgres" -o jsonpath='{.status.currentPrimary}'; }
healthy_database() { [ "$(kubectl -n "$NS" get cluster.postgresql.cnpg.io "$REL-postgres" -o jsonpath='{.status.readyInstances}')" = 3 ]; }
sql() { kubectl -n "$NS" exec "$(primary)" -c postgres -- psql -U postgres -d rampart -Atc "$1"; }

# outage <from> <to>: what the prober saw between two times: "<requests> <failed> <longest gap between two good answers, seconds>"
outage() {
  kubectl -n "$NS" logs prober | awk -v from="$1" -v to="$2" '
    BEGIN { last = from }
    $1 >= from && $1 <= to { n++; if ($2 == 200) { seen = 1; if ($1 - last > gap) gap = $1 - last; last = $1 } else bad++ }
    END { if (to - last > gap) gap = to - last; if (!seen) gap = to - from; printf "%d %d %d", n, bad, gap }'
}

log "CloudNativePG, and the chart with values-ha.yaml"
retry helm repo add cnpg https://cloudnative-pg.github.io/charts >/dev/null
retry helm repo update cnpg >/dev/null
chart="$(fetch_chart cnpg/cloudnative-pg "${CNPG_CHART_VERSION:-0.30.0}")"
helm upgrade --install cnpg "$chart" --namespace cnpg-system --create-namespace --wait --timeout 5m -f - <<YAML
# The operator moves the primary. With one copy, on the node that is lost, nothing moves for more than five minutes.
replicaCount: 2
affinity:
  podAntiAffinity:
    requiredDuringSchedulingIgnoredDuringExecution:
      - labelSelector: {matchLabels: {app.kubernetes.io/name: cloudnative-pg}}
        topologyKey: kubernetes.io/hostname
YAML
assert_eq "$(kubectl -n cnpg-system get pods -l app.kubernetes.io/name=cloudnative-pg --field-selector=status.phase=Running -o jsonpath='{range .items[*]}{.spec.nodeName}{"\n"}{end}' | sort -u | wc -l)" "2" "nodes with a copy of the CloudNativePG operator"
helm install "$REL" "$CHART" --namespace "$NS" --create-namespace -f "$CHART/values-ha.yaml" \
  --set "image.repository=$IMAGE_REPO" --set "image.tag=$IMAGE_TAG" --set image.pullPolicy=Never \
  --set database.cnpg.storage.size=1Gi --set seaweedfs.persistence.size=1Gi \
  --set resources.requests.cpu=100m --wait --wait-for-jobs --timeout 12m
wait_until 300 "three database instances" healthy_database

log "The replicas and the database instances are on three nodes each"
assert_eq "$(nodes_of "$app" | wc -l)" "3" "nodes with a replica"
assert_eq "$(nodes_of "cnpg.io/cluster=$REL-postgres" | wc -l)" "3" "nodes with a database instance"
kubectl -n "$NS" get pods -o wide

log "A tenant and an application, and a prober that reads the API"
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: Tenant
metadata: {name: ha}
spec: {displayName: "HA", namespaces: ["$TEAM_NS"]}
YAML
kubectl wait --for=condition=Ready tenant/ha --timeout=120s
new_application() {
  kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: Application
metadata: {name: $1, namespace: $TEAM_NS}
spec: {displayName: "$1"}
YAML
  kubectl -n "$TEAM_NS" wait --for=condition=Ready "application/$1" --timeout=180s
}
new_application before
kubectl apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata: {name: prober, namespace: $NS}
spec:
  nodeSelector: {node-role.kubernetes.io/control-plane: ""}   # not on a node that goes away
  tolerations: [{operator: Exists}]
  restartPolicy: Never
  terminationGracePeriodSeconds: 1
  containers:
    - name: curl
      image: $PROBE_IMAGE
      env:
        - {name: URL, value: "http://$REL.$NS.svc:8080"}
        - name: PASSWORD
          valueFrom: {secretKeyRef: {name: $REL-admin, key: password}}
      command:
        - sh
        - -c
        - |
          until curl -sf --max-time 5 -o /dev/null -c /tmp/jar -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"\$PASSWORD\"}" "\$URL/auth/local/login"; do sleep 1; done
          while :; do
            code=\$(curl -s --max-time 2 -o /dev/null -w '%{http_code}' -b /tmp/jar "\$URL/api/v1/applications")
            echo "\$(date +%s) \$code"
            sleep 0.2
          done
YAML
kubectl -n "$NS" wait --for=condition=Ready pod/prober --timeout=120s
answers() { [ "$(kubectl -n "$NS" logs prober --tail=5 | grep -c ' 200$')" = 5 ]; }
wait_until 60 "the prober's requests succeed" answers

node_of() { kubectl -n "$NS" get pod "$1" -o jsonpath='{.spec.nodeName}'; }
drain() { # drain <node> <name of an application to create meanwhile>: sets failed and gap
  local start requests; start=$(date +%s)
  kubectl drain "$1" --ignore-daemonsets --delete-emptydir-data --timeout=300s
  sleep 10
  read -r requests failed gap <<<"$(outage "$start" "$(date +%s)")"
  echo "drained $1: $requests requests, $failed failed, longest gap ${gap}s"
  [ "$requests" -gt 20 ] || fail "the prober made $requests requests only"
  new_application "$2"
  kubectl uncordon "$1"
  wait_until 300 "three replicas after the drain" kubectl -n "$NS" rollout status "deploy/$REL" --timeout=5s
  wait_until 300 "three database instances after the drain" healthy_database
  wait_until 60 "the prober's requests succeed" answers
}

log "Drain a node that does not hold the primary: nothing fails"
other="$(nodes_of "cnpg.io/cluster=$REL-postgres" | grep -vx "$(node_of "$(primary)")" | head -1)"
drain "$other" while-drained
drain_failed=$failed
assert_eq "$drain_failed" "0" "requests that failed while a node without the primary was drained"

log "Drain the node of the primary: a short handover"
before="$(primary)"
drain "$(node_of "$before")" while-handed-over
handover_failed=$failed handover_gap=$gap
[ "$(primary)" != "$before" ] || fail "the primary is still $before"
[ "$handover_gap" -le "$MAX_HANDOVER" ] || fail "no good answer for ${handover_gap}s; the most is ${MAX_HANDOVER}s"

log "Cut off the node of the database primary without warning"
old_primary="$(primary)"
lost="$(node_of "$old_primary")"
rows="$(sql "select count(*) from application")"
start=$(date +%s)
docker stop --time 0 "$lost" >/dev/null
new_primary() { p="$(primary)"; [ -n "$p" ] && [ "$p" != "$old_primary" ]; }
wait_until "$MAX_OUTAGE" "another instance becomes the primary" new_primary
echo "the primary moved from $old_primary to $(primary) after $(( $(date +%s) - start ))s"
wait_until "$MAX_OUTAGE" "the prober's requests succeed again" answers
sleep 20
read -r requests failed gap <<<"$(outage "$start" "$(date +%s)")"
echo "lost $lost: $requests requests, $failed failed, longest gap ${gap}s"
[ "$gap" -le "$MAX_OUTAGE" ] || fail "no good answer for ${gap}s; the most is ${MAX_OUTAGE}s"
assert_eq "$(sql "select count(*) from application")" "$rows" "applications after the failover"
new_application after-loss   # a write, through the operator: its leader may have been on the lost node

log "The node comes back"
docker start "$lost" >/dev/null
kubectl wait --for=condition=Ready "node/$lost" --timeout=180s
wait_until 420 "three database instances again" healthy_database
wait_until 300 "three replicas again" kubectl -n "$NS" rollout status "deploy/$REL" --timeout=5s
wait_until 60 "the prober's requests succeed" answers

{ echo "### High availability"; echo; echo "| Event | Failed requests | Longest gap |"; echo "|---|---|---|"
  echo "| Drain a node without the primary | $drain_failed | |"; echo "| Drain the primary's node | $handover_failed | ${handover_gap}s |"; echo "| Lose the primary's node | $failed of $requests | ${gap}s |"; } >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
log "OK"
