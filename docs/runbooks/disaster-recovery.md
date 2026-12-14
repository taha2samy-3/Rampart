# Rampart Disaster Recovery & PITR Runbook (H13)

This runbook covers continuous backups, pre-migration snapshots (D167), and Point-in-Time Recovery (PITR) for Rampart's CloudNativePG (CNPG) PostgreSQL cluster.

## 1. Enabling Continuous Backups & WAL Archiving

Create a Kubernetes Secret holding S3 credentials for the backup bucket:

```bash
kubectl -n rampart create secret generic rampart-backup-s3 \
  --from-literal=ACCESS_KEY_ID="$BACKUP_ACCESS_KEY" \
  --from-literal=ACCESS_SECRET_KEY="$BACKUP_SECRET_KEY"
```

Enable CNPG backups in Helm values:

```yaml
database:
  cnpg:
    enabled: true
    instances: 3
    backup:
      enabled: true
      destinationPath: "s3://rampart-backups/prod"
      endpointURL: "https://s3.internal.example" # optional for S3-compatible stores
      retentionPolicy: "30d"
      walCompression: gzip
      schedule: "0 0 2 * * *" # daily 02:00 UTC
      s3Credentials:
        existingSecret: rampart-backup-s3
```

Verify WAL archiving is healthy:

```bash
kubectl cnpg status rampart-db -n rampart
# Confirm: Continuous Archiving status = Working
```

## 2. Manual Pre-Upgrade Backup (Mandatory Before Data Migrations)

Before upgrading to a release with data migrations (e.g. 00058/00059 per D167):

```bash
kubectl -n rampart apply -f - <<EOF
apiVersion: postgresql.cnpg.io/v1
kind: Backup
metadata:
  name: rampart-pre-upgrade-$(date +%Y%m%d-%H%M%S)
spec:
  cluster:
    name: rampart-db
EOF

kubectl -n rampart get backup -w
```

Wait until `PHASE=completed` before running `helm upgrade`.

## 3. Point-in-Time Recovery (PITR)

To restore into a fresh CNPG cluster at a specific UTC timestamp (e.g. immediately prior to an accidental deletion or bad migration):

```yaml
database:
  cnpg:
    enabled: true
    backup:
      enabled: true
      destinationPath: "s3://rampart-backups/prod"
      s3Credentials:
        existingSecret: rampart-backup-s3
    recovery:
      enabled: true
      sourceClusterName: "rampart-db"
      targetTime: "2026-12-14T01:30:00Z" # omit to recover to latest archived WAL
```

Deploy or upgrade with the recovery values, wait for the CNPG cluster to reach `Cluster in healthy state`, then set `database.cnpg.recovery.enabled: false` in subsequent upgrades.

## 4. Post-Restore Verification Checklist

1. Confirm `goose_db_version` matches `database.minSchemaVersion`.
2. Verify Row-Level Security (`FORCE ROW LEVEL SECURITY`) is active on tenant-scoped tables.
3. Verify `/healthz` and `/readyz` return `200 OK` and a test query against `/api/v1/overview` succeeds.
4. Confirm `ScheduledBackup` resumes and WAL archiving shows `Working`.
