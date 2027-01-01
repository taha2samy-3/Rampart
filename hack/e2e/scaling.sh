#!/usr/bin/env bash
# The workers and KEDA on a throwaway kind cluster (docs/16 D243). It runs in CI.
#
#   1. With nothing to do there is no worker at all, and the server answers.
#   2. A report is uploaded: KEDA starts a worker, which reads it, and its finding is there.
#   3. More work than one worker takes: as many workers as it needs, and no more than the most that is allowed.
#   4. The work is over: the workers go, and none was killed in the middle of a job.
#
# The NetworkPolicy is on, so KEDA reaches the ops port and nothing else through it.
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
KEDA_VERSION=2.21.2
KEDA_SHA256=b012c7786cf7800800de03aacd4b76615ca8c3bd08e12ba7d0f52040982ae57c
MOST=3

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
pf=""
dump() {
  code=$?
  [ -z "$pf" ] || kill $pf 2>/dev/null || true
  [ "$code" = 0 ] && return
  echo; echo "##### diagnostics #####"
  kubectl -n "$NS" get pods,deploy,hpa,scaledobject,networkpolicy -o wide || true
  kubectl -n "$NS" describe scaledobject,hpa | tail -80 || true
  curl -s --max-time 5 http://127.0.0.1:19090/backlog || true
  kubectl -n "$NS" logs "deploy/$REL" --all-containers --tail=60 || true
  kubectl -n "$NS" logs -l app.kubernetes.io/name=rampart-worker --all-containers --prefix --tail=60 || true
  kubectl -n keda logs deploy/keda-operator --tail=60 || true
  kubectl -n "$NS" get events --sort-by=.lastTimestamp | tail -40 || true
}
trap dump EXIT

db() { kubectl -n "$NS" exec "$REL-postgres-1" -c postgres -- psql -U postgres -d rampart -v ON_ERROR_STOP=1 -Atc "$1"; }
workers() { kubectl -n "$NS" get pods -l app.kubernetes.io/name=rampart-worker -o name | wc -l; }
is_workers() { [ "$(workers)" = "$1" ]; }
wanted() { [ "$(kubectl -n "$NS" get deploy "$REL-worker" -o jsonpath='{.spec.replicas}')" = "$1" ]; }

log "KEDA $KEDA_VERSION and CloudNativePG"
keda="$(mktemp)"
curl -fsSL --retry 3 -o "$keda" "https://github.com/kedacore/keda/releases/download/v$KEDA_VERSION/keda-$KEDA_VERSION-core.yaml"
echo "$KEDA_SHA256  $keda" | sha256sum -c -
kubectl apply --server-side -f "$keda" >/dev/null
retry helm repo add cnpg https://cloudnative-pg.github.io/charts >/dev/null
retry helm repo update cnpg >/dev/null
chart="$(fetch_chart cnpg/cloudnative-pg "${CNPG_CHART_VERSION:-0.30.0}")"
helm upgrade --install cnpg "$chart" --namespace cnpg-system --create-namespace --wait --timeout 5m
kubectl -n keda rollout status deploy/keda-operator --timeout=180s
kubectl -n keda rollout status deploy/keda-metrics-apiserver --timeout=180s

log "The chart with workers that KEDA counts, none when there is nothing to do"
helm install "$REL" "$CHART" --namespace "$NS" --create-namespace -f "$CHART/values-parsers-v1-init.yaml" \
  --set "image.repository=$IMAGE_REPO" --set "image.tag=$IMAGE_TAG" --set image.pullPolicy=Never \
  --set database.cnpg.instances=1 --set database.cnpg.storage.size=1Gi --set seaweedfs.persistence.size=1Gi \
  --set resources.requests.cpu=100m --set resources.requests.memory=128Mi --set networkPolicy.enabled=true \
  --set workers.enabled=true --set workers.parallelReports=1 --set workers.stopTimeoutSeconds=60 \
  --set workers.keda.enabled=true --set workers.keda.minReplicas=0 --set "workers.keda.maxReplicas=$MOST" \
  --set workers.keda.pollingInterval=5 --set workers.keda.cooldownPeriod=15 \
  --wait --wait-for-jobs --timeout 12m
kubectl -n "$NS" wait --for=condition=Ready "scaledobject/$REL-worker" --timeout=120s
wait_until 180 "no worker while there is nothing to do" is_workers 0
kubectl -n "$NS" port-forward "svc/$REL" 18080:8080 >/tmp/pf.log 2>&1 &
pf=$!
kubectl -n "$NS" port-forward "svc/$REL-ops" 19090:9090 >/tmp/pf-ops.log 2>&1 &
pf="$pf $!"
kubectl -n "$NS" port-forward "svc/$REL-objectstore" 18333:8333 >/tmp/pf-objects.log 2>&1 &
pf="$pf $!"
wait_until 60 "the server answers" curl -fsS http://127.0.0.1:18080/api/v1/ui-config
wait_until 180 "the parser of the report is ready" kubectl wait --for=condition=Ready clusterparser/sarif --timeout=2s
echo "backlog: $(curl -fsS http://127.0.0.1:19090/backlog)"

log "A report is uploaded while there is no worker: one starts and reads it"
web=http://127.0.0.1:18080; jar="$(mktemp)"
field() { python3 -c 'import sys,json;print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
password="$(kubectl -n "$NS" get secret "$REL-admin" -o jsonpath='{.data.password}' | base64 -d)"
curl -fsS -c "$jar" -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$password\"}" "$web/auth/local/login"
csrf="$(curl -fsS -b "$jar" "$web/auth/session" | field csrfToken)"
# An upload does not create an application; the administrator's tenant is the built-in one.
db "insert into application (id, tenant_id, slug, name) values (gen_random_uuid(), '01931f6a-0000-7000-8000-000000000000', 'scaling', 'Scaling')" >/dev/null
report="$(mktemp)"
printf '%s' '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"semgrep","rules":[{"id":"e2e.scaling","shortDescription":{"text":"A finding of the scaling test"}}]}},"results":[{"ruleId":"e2e.scaling","level":"error","message":{"text":"found"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"main.go"},"region":{"startLine":7}}}]}]}]}' > "$report"
upload="$(curl -fsS -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
  -d "{\"format\":\"sarif\",\"filename\":\"e2e.sarif\",\"sizeBytes\":$(stat -c %s "$report"),\"context\":{\"application\":\"scaling\",\"repository\":\"https://git.example.com/e2e/scaling\",\"branch\":\"main\"}}" "$web/ingest/v1/uploads")"
put="$(field putUrl <<<"$upload")"
host="$(python3 -c 'import sys,urllib.parse as u;print(u.urlsplit(sys.argv[1]).netloc)' "$put")"
headers=()
while IFS= read -r h; do [ -z "$h" ] || headers+=(-H "$h"); done < <(python3 -c 'import sys,json
for k,v in (json.load(sys.stdin).get("putHeaders") or {}).items():
    if k.lower() not in ("host","content-length"): print(f"{k}: {v}")' <<<"$upload")
curl -fsS --connect-to "$host:127.0.0.1:18333" ${headers[@]+"${headers[@]}"} -T "$report" "$put"
run="$(curl -fsS -b "$jar" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d "{\"sha256\":\"$(sha256sum "$report" | cut -d' ' -f1)\"}" "$web/ingest/v1/uploads/$(field uploadId <<<"$upload")/complete" | field ingestRunId)"
wait_until 60 "KEDA asks for a worker" wanted 1
finished() { case "$(db "select status from ingest_run where id = '$run'")" in completed*|failed|stale) ;; *) return 1 ;; esac; }
wait_until 240 "the report is read" finished
assert_eq "$(db "select count(*) from finding where rule_id like '%e2e.scaling%'")" "1" "the finding of the report (run: $(db "select status, error from ingest_run where id = '$run'"))"
# Into a file: with pipefail, a grep that stops at its first match makes kubectl fail.
kubectl -n "$NS" logs "deploy/$REL" -c rampart >/tmp/server.log
grep -q 'this process adds jobs and runs none' /tmp/server.log || fail "the server runs jobs itself"

log "More work than one worker takes: the most that is allowed, and no more"
# Jobs that are marked as running and that nobody touches: work that stays for as long as the test needs it.
db "insert into river.river_job (queue, kind, state, args, max_attempts, attempt, attempted_at) select 'parse', 'e2e_held', 'running', '{}', 1, 1, now() from generate_series(1, 5)" >/dev/null
wait_until 120 "$MOST workers" wanted "$MOST"
wait_until 180 "$MOST workers run" bash -c "[ \"\$(kubectl -n $NS get deploy $REL-worker -o jsonpath='{.status.readyReplicas}')\" = $MOST ]"
sleep 20
wanted "$MOST" || fail "five reports of one a worker gave another number than $MOST: $(kubectl -n "$NS" get deploy "$REL-worker" -o jsonpath='{.spec.replicas}')"

log "The work is over: the workers go"
db "delete from river.river_job where kind = 'e2e_held'" >/dev/null
wait_until 240 "no worker is wanted" wanted 0
wait_until 120 "no worker is left" is_workers 0
assert_eq "$(curl -fsS http://127.0.0.1:19090/backlog | field reports)" "0" "reports that wait"
curl -fsS "$web/api/v1/ui-config" >/dev/null || fail "the server does not answer without workers"
assert_eq "$(db "select count(*) from river.river_job where state in ('retryable', 'discarded', 'running')")" "0" "jobs that were cut off"
log "OK"
