#!/usr/bin/env bash
# The backup and point-in-time recovery drill of docs/runbooks/disaster-recovery.md (H13, docs/56 B6, D183), on a
# throwaway kind cluster. It runs in CI.
#
#  1. cert-manager, CloudNativePG and the Barman Cloud plugin, at pinned versions.
#  2. Rampart with backups on, archiving to the bundled SeaweedFS.
#  3. A marker row, a base backup, two more rows on either side of a recorded time T, and the WAL archived.
#  4. A second release restores the archive to T into another namespace: the rows before T are there, the row after
#     T is not, Rampart's own data (schema, tenant) came back, and the server runs on it.
#
# It refuses to run unless the current kubectl context is a local kind cluster.
set -euo pipefail
# shellcheck source=hack/e2e/lib.sh
. "$(dirname "$0")/lib.sh"

: "${IMAGE_REPO:?}" "${IMAGE_TAG:?}"
CHART=deploy/helm/rampart
SRC_NS=rampart-system
SRC=rampart
DST_NS=rampart-restore
DST=restored
# rampart.fullname: the release name when it already holds the chart's name, else "<release>-rampart" (Helm's rule).
fullname() { if [[ $1 == *rampart* ]]; then echo "$1"; else echo "$1-rampart"; fi; }
CLUSTER="$(fullname "$SRC")-postgres"   # rampart.cnpgName of the source release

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
  kubectl get all,jobs,pvc,clusters.postgresql.cnpg.io,backups.postgresql.cnpg.io,objectstores.barmancloud.cnpg.io -A 2>&1 | tail -80 || true
  for ns in "$SRC_NS" "$DST_NS"; do
    kubectl -n "$ns" describe clusters.postgresql.cnpg.io 2>&1 | tail -60 || true
    kubectl -n "$ns" logs -l cnpg.io/podRole=instance --all-containers --tail=80 2>&1 || true
    # Rampart itself: this run of each container and the one before it (a pod in back-off says why only there).
    for pod in $(kubectl -n "$ns" get pod -l app.kubernetes.io/name=rampart -o name 2>/dev/null); do
      echo "--- $ns $pod"
      kubectl -n "$ns" logs "$pod" --all-containers --prefix --tail=60 2>&1 || true
      kubectl -n "$ns" logs "$pod" --all-containers --prefix --previous --tail=60 2>&1 || true
    done
    kubectl -n "$ns" get events --sort-by=.lastTimestamp 2>&1 | tail -30 || true
  done
  kubectl -n cnpg-system logs -l app.kubernetes.io/name=plugin-barman-cloud --tail=80 2>&1 || true
}
trap '[ "$?" -eq 0 ] || dump' EXIT   # EXIT, not ERR: fail exits, and an exit raises no ERR

# psql as the superuser on a cluster's primary.
pg() {
  local ns="$1" cluster="$2" sql="$3" pod
  pod="$(kubectl -n "$ns" get pod -l "cnpg.io/cluster=$cluster,cnpg.io/instanceRole=primary" -o jsonpath='{.items[0].metadata.name}')"
  kubectl -n "$ns" exec "$pod" -c postgres -- psql -U postgres -d rampart -v ON_ERROR_STOP=1 -Atc "$sql"
}

# The command's output is dropped, so it must return and never call fail.
wait_for() { # wait_for <seconds> <description> <command...>
  local secs="$1" what="$2"; shift 2
  for _ in $(seq 1 "$secs"); do if "$@" >/dev/null 2>&1; then return 0; fi; sleep 1; done
  fail "timed out after ${secs}s waiting for $what"
}

log "cert-manager, CloudNativePG and the Barman Cloud plugin"
retry helm repo add jetstack https://charts.jetstack.io >/dev/null
retry helm repo add cnpg https://cloudnative-pg.github.io/charts >/dev/null
retry helm repo update jetstack cnpg >/dev/null
chart="$(fetch_chart jetstack/cert-manager "${CERT_MANAGER_VERSION:-v1.22.0}")"
helm upgrade --install cert-manager "$chart" \
  --namespace cert-manager --create-namespace --set crds.enabled=true --wait --timeout 5m
chart="$(fetch_chart cnpg/cloudnative-pg "${CNPG_CHART_VERSION:-0.30.0}")"
helm upgrade --install cnpg "$chart" \
  --namespace cnpg-system --create-namespace --wait --timeout 5m
chart="$(fetch_chart cnpg/plugin-barman-cloud "${BARMAN_PLUGIN_CHART_VERSION:-0.9.0}")"
helm upgrade --install plugin-barman-cloud "$chart" \
  --namespace cnpg-system --wait --timeout 5m

retry helm dependency update "$CHART" >/dev/null
common=(--set image.pullPolicy=Never --set "image.repository=$IMAGE_REPO" --set "image.tag=$IMAGE_TAG"
  --set database.cnpg.instances=1 --set database.cnpg.storage.size=1Gi --set seaweedfs.persistence.size=1Gi
  --set database.cnpg.backup.destinationPath=s3://rampart-backups/drill
  --set "database.cnpg.backup.endpointURL=http://$(fullname "$SRC")-objectstore.$SRC_NS.svc:8333"
  --set database.cnpg.backup.s3Credentials.existingSecret=backup-s3
  --set database.cnpg.backup.s3Credentials.accessKeyIdKey=accessKey
  --set database.cnpg.backup.s3Credentials.secretAccessKeyKey=secretKey)

# The restore below reads the bundled object store from another namespace, which its NetworkPolicy has to let in.
source=("${common[@]}" --set-json
  "seaweedfs.networkPolicy.extraIngressPeers=[{\"namespaceSelector\":{\"matchLabels\":{\"kubernetes.io/metadata.name\":\"$DST_NS\"}}}]")

log "Rampart with backups on, archiving to the bundled SeaweedFS"
kubectl create namespace "$SRC_NS" --dry-run=client -o yaml | kubectl apply -f -
# The object store's credentials are generated by the chart; the backup Secret is created from them once they exist.
# First install without backup so SeaweedFS and its Secret exist, then turn backup on.
helm install "$SRC" "$CHART" -n "$SRC_NS" "${source[@]}" --wait --wait-for-jobs --timeout 10m
kubectl -n "$SRC_NS" get secret "$(fullname "$SRC")-objectstore" -o json |
  python3 -c 'import json,sys; s=json.load(sys.stdin); print(json.dumps({"apiVersion":"v1","kind":"Secret","metadata":{"name":"backup-s3"},"type":"Opaque","data":{k:s["data"][k] for k in ("accessKey","secretKey")}}))' |
  kubectl -n "$SRC_NS" apply -f -
helm upgrade "$SRC" "$CHART" -n "$SRC_NS" "${source[@]}" --set database.cnpg.backup.enabled=true --wait --timeout 10m
kubectl -n "$SRC_NS" get objectstores.barmancloud.cnpg.io "$CLUSTER-backup" >/dev/null
# Turning backups on restarts the instance with the plugin beside it. ContinuousArchiving is already True before that (with
# no archiver, archiving "succeeds"), and a backup taken then fails at once: the instance has no plugin to call.
plugin_running() {
  local pod names ready
  pod="$(kubectl -n "$SRC_NS" get pod -l "cnpg.io/cluster=$CLUSTER,cnpg.io/instanceRole=primary" -o jsonpath='{.items[0].metadata.name}')" || return 1
  names="$(kubectl -n "$SRC_NS" get pod "$pod" -o jsonpath='{.spec.initContainers[*].name} {.spec.containers[*].name}')" || return 1
  ready="$(kubectl -n "$SRC_NS" get pod "$pod" -o jsonpath='{.metadata.deletionTimestamp}{.status.conditions[?(@.type=="Ready")].status}')" || return 1
  [[ " $names " == *" plugin-barman-cloud "* && "$ready" = True ]]
}
wait_for 300 "the instance to restart with the backup plugin" plugin_running
healthy() { [ "$(kubectl -n "$SRC_NS" get clusters.postgresql.cnpg.io "$CLUSTER" -o jsonpath='{.status.phase}')" = "Cluster in healthy state" ]; }
wait_for 300 "the cluster to be healthy" healthy
archiving() {
  [ "$(kubectl -n "$SRC_NS" get clusters.postgresql.cnpg.io "$CLUSTER" -o jsonpath='{.status.conditions[?(@.type=="ContinuousArchiving")].status}')" = True ]
}
wait_for 300 "continuous archiving" archiving

log "Data: a tenant through the operator, and marker rows"
kubectl apply -f - <<'YAML'
apiVersion: rampart.aspm.dev/v1alpha1
kind: Tenant
metadata: {name: drill}
spec: {displayName: "Drill", namespaces: ["drill-team"]}
YAML
tenant_in_db() { [ "$(pg "$SRC_NS" "$CLUSTER" "select count(*) from tenant where slug = 'drill'")" = 1 ]; }
wait_for 120 "the tenant in the database" tenant_in_db
schema="$(pg "$SRC_NS" "$CLUSTER" "select max(version_id) from goose_db_version where is_applied")"
pg "$SRC_NS" "$CLUSTER" "create table drill_marker (n int primary key, at timestamptz not null default clock_timestamp()); insert into drill_marker (n) values (1)"

log "A base backup (method plugin)"
kubectl -n "$SRC_NS" apply -f - <<YAML
apiVersion: postgresql.cnpg.io/v1
kind: Backup
metadata: {name: drill-base}
spec:
  cluster: {name: $CLUSTER}
  method: plugin
  pluginConfiguration: {name: barman-cloud.cloudnative-pg.io}
YAML
backup_field() { kubectl -n "$SRC_NS" get backups.postgresql.cnpg.io drill-base -o "jsonpath={.status.$1}"; }
backup_over() { [[ "$(backup_field phase)" =~ ^(completed|failed)$ ]]; }
wait_for 600 "the base backup" backup_over
[ "$(backup_field phase)" = completed ] || fail "the base backup failed: $(backup_field error)"

log "Rows on either side of the recovery target, then the WAL archived"
pg "$SRC_NS" "$CLUSTER" "insert into drill_marker (n) values (2)"
sleep 2
target="$(pg "$SRC_NS" "$CLUSTER" "select to_char(clock_timestamp() at time zone 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')")"
sleep 2
pg "$SRC_NS" "$CLUSTER" "insert into drill_marker (n) values (3)"
wal="$(pg "$SRC_NS" "$CLUSTER" "select pg_walfile_name(pg_switch_wal())")"
echo "recovery target $target; waiting for WAL $wal to be archived"
# WAL file names sort in the order they were written (same timeline), so "at or after" is a string comparison.
archived() { local last; last="$(pg "$SRC_NS" "$CLUSTER" "select coalesce(last_archived_wal, '') from pg_stat_archiver")"; [[ ! "$last" < "$wal" ]]; }
wait_for 300 "WAL $wal archived" archived

log "Restore to the target into another namespace and release"
kubectl create namespace "$DST_NS" --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "$SRC_NS" get secret backup-s3 -o json |
  python3 -c 'import json,sys; s=json.load(sys.stdin); print(json.dumps({"apiVersion":"v1","kind":"Secret","metadata":{"name":"backup-s3"},"type":"Opaque","data":s["data"]}))' |
  kubectl -n "$DST_NS" apply -f -
# The restored release must not reconcile Tenants of its own (it would fight the source's operator over cluster
# resources); it is here to prove that the server starts on the restored database. Nor may it install the cluster-wide
# defaults (compliance frameworks, policies, parsers, the default feed, the built-in matcher): the source release owns them in this cluster,
# and Helm refuses to install a resource another release owns. A real recovery is into another cluster, where they
# are installed as usual.
helm install "$DST" "$CHART" -n "$DST_NS" "${common[@]}" \
  --set database.cnpg.recovery.enabled=true --set "database.cnpg.recovery.sourceClusterName=$CLUSTER" \
  --set "database.cnpg.recovery.targetTime=$target" --set operator.enabled=false \
  --set policies.enabled=false --set parsers.defaultParsers.enabled=false \
  --set sbomParsers.defaultSBOMParsers.enabled=false --set feeds.defaultMirror.enabled=false \
  --set sbomAnalyzer.enabled=false \
  --wait --wait-for-jobs --timeout 15m
RCLUSTER="$(fullname "$DST")-postgres"

log "What came back"
assert_eq "$(pg "$DST_NS" "$RCLUSTER" "select string_agg(n::text, ',' order by n) from drill_marker")" "1,2" "rows restored to the target (3 was written after it)"
assert_eq "$(pg "$DST_NS" "$RCLUSTER" "select count(*) from tenant where slug = 'drill'")" "1" "the tenant came back"
assert_eq "$(pg "$DST_NS" "$RCLUSTER" "select max(version_id) from goose_db_version where is_applied")" "$schema" "schema version"
assert_eq "$(pg "$DST_NS" "$RCLUSTER" "select pg_is_in_recovery()")" "f" "the restored cluster is promoted"
kubectl -n "$DST_NS" get secret "$RCLUSTER-app" >/dev/null || fail "no $RCLUSTER-app Secret: the migration job cannot sign in"
ready="$(kubectl -n "$DST_NS" get deploy -l "app.kubernetes.io/instance=$DST" -o jsonpath='{range .items[*]}{.status.readyReplicas}{" "}{end}')"
[ -n "${ready// /}" ] || fail "no ready Rampart deployment on the restored database"
# The source keeps archiving: write a new marker, switch WAL, and wait for that new segment to be archived.
pg "$SRC_NS" "$CLUSTER" "insert into drill_marker (n) values (4)"
wal2="$(pg "$SRC_NS" "$CLUSTER" "select pg_walfile_name(pg_switch_wal())")"
echo "post-restore check: waiting for source WAL $wal2 to be archived"
archived_wal2() { local last; last="$(pg "$SRC_NS" "$CLUSTER" "select coalesce(last_archived_wal, '') from pg_stat_archiver")"; [[ ! "$last" < "$wal2" ]]; }
wait_for 300 "source WAL $wal2 archived after restore" archived_wal2

trap - EXIT
echo
echo "PASS: backup and point-in-time recovery drill"
