# Rampart Disaster Recovery & PITR Runbook (H13)

This runbook covers continuous backups, pre-migration snapshots (D167), and Point-in-Time Recovery (PITR) for Rampart's CloudNativePG (CNPG) PostgreSQL cluster.

The chart names the cluster `<release>-rampart-postgres` (for the release `rampart`: `rampart-rampart-postgres`).

## 0. Requirements

Backups go through the **Barman Cloud plugin** by default (`database.cnpg.backup.method: plugin`, D183). CloudNativePG removes its in-tree `barmanObjectStore` in 1.32 (deprecated since 1.26). The plugin needs:

- CloudNativePG 1.30 or newer;
- cert-manager;
- the plugin, installed in the operator's namespace.

```bash
helm upgrade --install plugin-barman-cloud cnpg/plugin-barman-cloud --namespace cnpg-system --version 0.9.0 --wait
```

On CloudNativePG 1.31 or older without the plugin, `database.cnpg.backup.method: barmanObjectStore` keeps the in-tree way.

The drill of this runbook runs in CI (`hack/e2e/backup-drill.sh`, job "Backup and PITR drill on kind"): a base backup, a recovery to a time into another release, and the checks of section 4.

## 1. Enabling Continuous Backups & WAL Archiving

Create a Kubernetes Secret holding S3 credentials for the backup bucket:

```bash
kubectl -n rampart create secret generic rampart-backup-s3 \
  --from-literal=ACCESS_KEY_ID="$BACKUP_ACCESS_KEY" \
  --from-literal=ACCESS_SECRET_KEY="$BACKUP_SECRET_KEY"
```

Enable backups in Helm values:

```yaml
database:
  cnpg:
    enabled: true
    instances: 3
    backup:
      enabled: true
      method: plugin                             # default; barmanObjectStore on CloudNativePG <= 1.31 without the plugin
      destinationPath: "s3://rampart-backups/prod"
      endpointURL: "https://s3.internal.example" # optional for S3-compatible stores
      retentionPolicy: "30d"
      walCompression: gzip
      schedule: "0 0 2 * * *"                    # daily 02:00 UTC
      s3Credentials:
        existingSecret: rampart-backup-s3
```

With the plugin, the chart creates an `ObjectStore` named `<release>-rampart-postgres-backup`. The cluster archives to the folder `serverName`, which is the cluster's name unless `backup.serverName` is set.

Verify WAL archiving is healthy:

```bash
kubectl -n rampart get clusters.postgresql.cnpg.io rampart-rampart-postgres \
  -o jsonpath='{.status.conditions[?(@.type=="ContinuousArchiving")].status}'   # True
```

## 2. Manual Pre-Upgrade Backup (Mandatory Before Data Migrations)

Before upgrading to a release with data migrations (e.g. 00058/00059 per D167), save this as `backup.yaml` (with the in-tree method, `method: barmanObjectStore` and no `pluginConfiguration`):

```yaml
apiVersion: postgresql.cnpg.io/v1
kind: Backup
metadata:
  generateName: rampart-pre-upgrade-
spec:
  cluster:
    name: rampart-rampart-postgres
  method: plugin
  pluginConfiguration:
    name: barman-cloud.cloudnative-pg.io
```

```bash
kubectl -n rampart create -f backup.yaml
kubectl -n rampart get backups.postgresql.cnpg.io -w
```

Wait until `PHASE=completed` before running `helm upgrade`.

## 3. Point-in-Time Recovery (PITR)

Restore into a **new release** (another release name or namespace) at a UTC time, for example just before an accidental deletion or a bad migration:

```yaml
database:
  cnpg:
    enabled: true
    backup:
      enabled: true
      destinationPath: "s3://rampart-backups/prod"
      s3Credentials:
        existingSecret: rampart-backup-s3
      # The restored cluster archives too, so it needs a folder of its own: CloudNativePG refuses to archive into a
      # non-empty one ("Expected empty archive") and the cluster stays in "Setting up primary". The chart refuses the
      # source's name when it renders.
      serverName: "rampart-restored-2026-12-14"
    recovery:
      enabled: true
      sourceClusterName: "rampart-rampart-postgres"   # the source's folder
      targetTime: "2026-12-14T01:30:00Z"              # omit to recover to the latest archived WAL
```

The recovery creates the owner's Secret (`<release>-rampart-postgres-app`) as initdb does, so the migration Job can sign in. Wait until the cluster is healthy. A changed `bootstrap` has no effect on a cluster that already exists, so `recovery.enabled` may stay on.

**When the backups lie in the bundled object store** of a release that still runs, and you restore into another namespace: the store's
NetworkPolicy lets in only the pods of its own release, and the restore waits with `Connect timeout on endpoint URL`. Name the
namespace you restore into in the values of the release that holds the store, and upgrade it first:

```yaml
seaweedfs:
  networkPolicy:
    extraIngressPeers:
      - namespaceSelector:
          matchLabels:
            kubernetes.io/metadata.name: rampart-restore
```

## 4. Post-Restore Verification Checklist

1. Confirm `goose_db_version` matches `database.minSchemaVersion`, and that a known tenant and its data came back.
2. Verify Row-Level Security (`FORCE ROW LEVEL SECURITY`) is active on tenant-scoped tables.
3. Verify `/healthz` and `/readyz` return `200 OK` and a test query against `/api/v1/overview` succeeds.
4. Confirm `ScheduledBackup` resumes and WAL archiving shows `Working`.
