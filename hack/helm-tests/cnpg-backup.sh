#!/usr/bin/env bash
# Render tests of the CloudNativePG backup and recovery templates (H13, D183). helm template only: no cluster.
set -euo pipefail
CHART="${CHART:-deploy/helm/rampart}"
pass=0
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { pass=$((pass + 1)); echo "ok   $*"; }
render() { helm template t "$CHART" --namespace rampart "$@"; }
show() { local f="$1"; shift; render --show-only "templates/$f" "$@" 2>/dev/null || true; }

backup=(--set database.cnpg.backup.enabled=true --set database.cnpg.backup.destinationPath=s3://bk/prod
  --set database.cnpg.backup.s3Credentials.existingSecret=bk-creds)
recover=(--set database.cnpg.recovery.enabled=true --set database.cnpg.recovery.sourceClusterName=t-rampart-postgres)

# 1. Off by default: no backup, no ObjectStore, no ScheduledBackup.
out="$(render)"
grep -q 'kind: ObjectStore' <<<"$out" && fail "an ObjectStore without backup"
grep -q 'kind: ScheduledBackup' <<<"$out" && fail "a ScheduledBackup without backup"
grep -qE '^\s+(plugins|backup):' <<<"$(show cnpg-cluster.yaml)" && fail "backup settings without backup"
ok "off by default"
grep -qE '^  smartShutdownTimeout: 0$' <<<"$(show cnpg-cluster.yaml)" || fail "a restart of the database waits for connections that never end"
ok "a restart does not wait for connections"

# 2. The plugin is the default method: ObjectStore, plugins with the archiver, ScheduledBackup with method plugin.
os="$(show cnpg-objectstore.yaml "${backup[@]}")"
grep -q 'apiVersion: barmancloud.cnpg.io/v1' <<<"$os" || fail "no ObjectStore with the plugin"
grep -q 'name: t-rampart-postgres-backup' <<<"$os" || fail "ObjectStore name"
grep -q 'destinationPath: "s3://bk/prod"' <<<"$os" || fail "ObjectStore destinationPath"
grep -q 'retentionPolicy: "30d"' <<<"$os" || fail "ObjectStore retentionPolicy"
grep -q 'name: "bk-creds"' <<<"$os" || fail "ObjectStore credentials"
grep -q 'serverName' <<<"$os" && fail "the ObjectStore must leave serverName empty (plugin docs)"
cl="$(show cnpg-cluster.yaml "${backup[@]}")"
grep -q 'name: barman-cloud.cloudnative-pg.io' <<<"$cl" || fail "no plugin in the cluster"
grep -q 'isWALArchiver: true' <<<"$cl" || fail "the plugin does not archive WAL"
grep -q 'barmanObjectName: t-rampart-postgres-backup' <<<"$cl" || fail "plugin object store"
grep -q 'serverName: "t-rampart-postgres"' <<<"$cl" || fail "plugin serverName defaults to the cluster name"
grep -q 'barmanObjectStore' <<<"$cl" && fail "in-tree barmanObjectStore with the plugin"
sb="$(show cnpg-scheduled-backup.yaml "${backup[@]}")"
grep -q 'method: plugin' <<<"$sb" || fail "ScheduledBackup method"
grep -q 'name: barman-cloud.cloudnative-pg.io' <<<"$sb" || fail "ScheduledBackup plugin"
ok "plugin method (default)"

# 3. The in-tree method stays for CloudNativePG 1.31 and older.
cl="$(show cnpg-cluster.yaml "${backup[@]}" --set database.cnpg.backup.method=barmanObjectStore)"
grep -q 'barmanObjectStore:' <<<"$cl" || fail "in-tree method"
grep -q 'serverName: "t-rampart-postgres"' <<<"$cl" || fail "in-tree serverName"
grep -q 'plugins:' <<<"$cl" && fail "plugins with the in-tree method"
[ -z "$(show cnpg-objectstore.yaml "${backup[@]}" --set database.cnpg.backup.method=barmanObjectStore)" ] || fail "ObjectStore with the in-tree method"
grep -q 'method: barmanObjectStore' <<<"$(show cnpg-scheduled-backup.yaml "${backup[@]}" --set database.cnpg.backup.method=barmanObjectStore)" || fail "in-tree ScheduledBackup"
ok "barmanObjectStore method"

# 4. A method that does not exist is refused.
render "${backup[@]}" --set database.cnpg.backup.method=volumeSnapshot >/dev/null 2>&1 && fail "unknown method accepted"
ok "unknown method refused"

# 5. Required values are required.
render --set database.cnpg.backup.enabled=true --set database.cnpg.backup.s3Credentials.existingSecret=x >/dev/null 2>&1 && fail "no destinationPath accepted"
render --set database.cnpg.backup.enabled=true --set database.cnpg.backup.destinationPath=s3://x >/dev/null 2>&1 && fail "no credentials accepted"
render "${backup[@]}" --set database.cnpg.recovery.enabled=true >/dev/null 2>&1 && fail "recovery without a source accepted"
ok "required values"

# 6. Recovery: from the source's folder, with database and owner so the -app Secret exists, and no archiving.
cl="$(show cnpg-cluster.yaml "${recover[@]}" --set database.cnpg.backup.destinationPath=s3://bk/prod --set database.cnpg.backup.s3Credentials.existingSecret=bk-creds --set database.cnpg.recovery.targetTime=2026-12-20T10:00:00Z)"
grep -q 'source: backup-source' <<<"$cl" || fail "recovery source"
grep -q 'owner: rampart_owner' <<<"$cl" || fail "recovery owner"
grep -q 'database: rampart' <<<"$cl" || fail "recovery database"
grep -q 'targetTime: "2026-12-20T10:00:00Z"' <<<"$cl" || fail "targetTime"
grep -q 'initdb:' <<<"$cl" && fail "initdb with recovery"
grep -A6 'externalClusters:' <<<"$cl" | grep -q 'serverName: "t-rampart-postgres"' || fail "recovery reads the source's folder"
grep -q 'isWALArchiver' <<<"$cl" && fail "a recovery without backup archives"
grep -q 'kind: ObjectStore' <<<"$(show cnpg-objectstore.yaml "${recover[@]}" --set database.cnpg.backup.destinationPath=s3://bk/prod --set database.cnpg.backup.s3Credentials.existingSecret=bk-creds)" || fail "recovery needs the ObjectStore"
ok "recovery"

# 7. A restored cluster that archives under its source's name is refused (CloudNativePG: "Expected empty archive").
err="$(render "${backup[@]}" "${recover[@]}" 2>&1 >/dev/null || true)"
grep -q 'must archive under another name' <<<"$err" || fail "same serverName accepted: $err"
err="$(render "${backup[@]}" "${recover[@]}" --set database.cnpg.backup.serverName=t-rampart-postgres 2>&1 >/dev/null || true)"
grep -q 'must archive under another name' <<<"$err" || fail "explicit same serverName accepted"
cl="$(show cnpg-cluster.yaml "${backup[@]}" "${recover[@]}" --set database.cnpg.backup.serverName=restored-1)"
grep -q 'serverName: "restored-1"' <<<"$cl" || fail "restored cluster archives under its own name"
grep -q 'isWALArchiver: true' <<<"$cl" || fail "restored cluster with backup archives"
ok "archive name guard"

# 8. Another release restoring a backup made by this one: the default serverName of the new cluster differs.
cl="$(helm template other "$CHART" --show-only templates/cnpg-cluster.yaml "${backup[@]}" "${recover[@]}")"
grep -q 'serverName: "other-rampart-postgres"' <<<"$cl" || fail "another release archives under its own name"
ok "restore into another release"

echo "cnpg backup render tests: $pass passed"
