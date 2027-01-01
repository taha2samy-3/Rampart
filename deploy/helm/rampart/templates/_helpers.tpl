{{/*
Expand the name of the chart.
*/}}
{{- define "rampart.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "rampart.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "rampart.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "rampart.labels" -}}
helm.sh/chart: {{ include "rampart.chart" . }}
{{ include "rampart.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "rampart.selectorLabels" -}}
app.kubernetes.io/name: {{ include "rampart.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
The labels of the workers (D243). Another name than the server's: the Service, the PodDisruptionBudget and the Deployment of the
server select its pods by name and instance, and a worker answers no request.
*/}}
{{- define "rampart.workerSelectorLabels" -}}
app.kubernetes.io/name: {{ include "rampart.name" . }}-worker
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "rampart.workerLabels" -}}
helm.sh/chart: {{ include "rampart.chart" . }}
{{ include "rampart.workerSelectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Create the name of the service account to use
*/}}
{{- define "rampart.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "rampart.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}


{{/*
CloudNativePG cluster name.
*/}}
{{- define "rampart.cnpgName" -}}
{{- printf "%s-postgres" (include "rampart.fullname" .) -}}
{{- end }}

{{/*
Database credentials as environment variables (D4). Least privilege per workload:
  role "runtime": rampart_app (RLS enforced) and rampart_system (tenant bootstrap).
  role "migrate": rampart_owner only, used by `rampart migrate up`.
Passwords come from Secrets, never from values. With the bundled CloudNativePG the
role passwords are chart-generated Secrets and the owner password is the one CNPG
generates for the initdb owner; otherwise database.existingSecret supplies the URLs.
*/}}
{{- define "rampart.dbEnv" -}}
{{- $root := .root -}}
{{- $full := include "rampart.fullname" $root -}}
{{- if $root.Values.database.cnpg.enabled -}}
{{- $host := printf "%s-rw" (include "rampart.cnpgName" $root) -}}
{{- if eq .role "migrate" }}
- name: DB_OWNER_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "rampart.cnpgName" $root }}-app
      key: password
- name: RAMPART_DATABASE_MIGRATE_URL
  value: "postgres://rampart_owner:$(DB_OWNER_PASSWORD)@{{ $host }}:5432/rampart?sslmode=require"
{{- else }}
- name: DB_APP_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ $full }}-db-app
      key: password
- name: DB_SYSTEM_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ $full }}-db-system
      key: password
- name: RAMPART_DATABASE_URL
  value: "postgres://rampart_app:$(DB_APP_PASSWORD)@{{ $host }}:5432/rampart?sslmode=require"
- name: RAMPART_DATABASE_DIRECT_URL
  value: "postgres://rampart_app:$(DB_APP_PASSWORD)@{{ $host }}:5432/rampart?sslmode=require"
- name: RAMPART_DATABASE_SYSTEM_URL
  value: "postgres://rampart_system:$(DB_SYSTEM_PASSWORD)@{{ $host }}:5432/rampart?sslmode=require"
{{- end }}
{{- else }}
{{- $secret := required "database.existingSecret is required when database.cnpg.enabled=false" $root.Values.database.existingSecret -}}
{{- if eq .role "migrate" }}
- name: RAMPART_DATABASE_MIGRATE_URL
  valueFrom: {secretKeyRef: {name: {{ $secret | quote }}, key: migrateUrl}}
{{- else }}
- name: RAMPART_DATABASE_URL
  valueFrom: {secretKeyRef: {name: {{ $secret | quote }}, key: url}}
- name: RAMPART_DATABASE_DIRECT_URL
  valueFrom: {secretKeyRef: {name: {{ $secret | quote }}, key: directUrl}}
- name: RAMPART_DATABASE_SYSTEM_URL
  valueFrom: {secretKeyRef: {name: {{ $secret | quote }}, key: systemUrl}}
{{- end }}
{{- end }}
{{- end }}

{{/*
Retention settings (docs/16 D53), shared by the server and the maintenance CronJob so both read the same days.
*/}}
{{- define "rampart.retentionEnv" -}}
{{- $r := .Values.retention -}}
- name: RAMPART_RETENTION_ENABLED
  value: {{ $r.enabled | quote }}
- name: RAMPART_RETENTION_INTERVAL
  value: {{ $r.interval | quote }}
- name: RAMPART_RETENTION_OCCURRENCES_DAYS
  value: {{ $r.occurrencesDays | quote }}
- name: RAMPART_RETENTION_RAW_REPORTS_DAYS
  value: {{ $r.rawReportsDays | quote }}
- name: RAMPART_RETENTION_SECRET_REPORTS_DAYS
  value: {{ $r.secretReportsDays | quote }}
- name: RAMPART_RETENTION_RESOLVED_FINDINGS_DAYS
  value: {{ $r.resolvedFindingsDays | quote }}
- name: RAMPART_RETENTION_EVENTS_DAYS
  value: {{ $r.eventsDays | quote }}
- name: RAMPART_RETENTION_AUDIT_DAYS
  value: {{ $r.auditDays | quote }}
- name: RAMPART_RETENTION_RUN_RESULTS_DAYS
  value: {{ $r.runResultsDays | quote }}
{{- $s := $r.sboms | default dict }}
- name: RAMPART_RETENTION_SBOMS_KEEP_PER_TRACK
  value: {{ (hasKey $s "keepPerTrack" | ternary $s.keepPerTrack 50) | quote }}
- name: RAMPART_RETENTION_SBOMS_MAX_AGE_DAYS
  value: {{ (hasKey $s "maxAgeDays" | ternary $s.maxAgeDays 400) | quote }}
{{- end -}}

{{/*
Backups and recovery of the bundled CloudNativePG cluster (H13, D183).
*/}}
{{- define "rampart.cnpgBackupMethod" -}}
{{- $m := default "plugin" .Values.database.cnpg.backup.method -}}
{{- if not (has $m (list "plugin" "barmanObjectStore")) -}}
{{- fail (printf "database.cnpg.backup.method must be plugin or barmanObjectStore, not %q" $m) -}}
{{- end -}}
{{- $m -}}
{{- end }}

{{- define "rampart.cnpgObjectStoreName" -}}
{{- printf "%s-backup" (include "rampart.cnpgName" .) -}}
{{- end }}

{{/* The folder of this cluster in the object store: backup.serverName, or the cluster's name. */}}
{{- define "rampart.cnpgServerName" -}}
{{- default (include "rampart.cnpgName" .) .Values.database.cnpg.backup.serverName -}}
{{- end }}

{{/* What the in-tree barmanObjectStore and the plugin's ObjectStore share. */}}
{{- define "rampart.cnpgObjectStoreConfig" -}}
{{- $b := .Values.database.cnpg.backup -}}
destinationPath: {{ required "database.cnpg.backup.destinationPath is required with backup or recovery" $b.destinationPath | quote }}
{{- if $b.endpointURL }}
endpointURL: {{ $b.endpointURL | quote }}
{{- end }}
s3Credentials:
  accessKeyId:
    name: {{ required "database.cnpg.backup.s3Credentials.existingSecret is required with backup or recovery" $b.s3Credentials.existingSecret | quote }}
    key: {{ $b.s3Credentials.accessKeyIdKey | quote }}
  secretAccessKey:
    name: {{ $b.s3Credentials.existingSecret | quote }}
    key: {{ $b.s3Credentials.secretAccessKeyKey | quote }}
wal:
  compression: {{ $b.walCompression }}
{{- end }}

{{/*
A recovered cluster that archives must not write where its source does: CloudNativePG refuses a non-empty archive
("Expected empty archive") and the cluster stays in "Setting up primary". Refused here instead, when the chart is rendered.
*/}}
{{- define "rampart.cnpgBackupGuard" -}}
{{- $c := .Values.database.cnpg -}}
{{- if $c.recovery.enabled -}}
{{- $src := required "database.cnpg.recovery.sourceClusterName is required when recovery.enabled=true" $c.recovery.sourceClusterName -}}
{{- if and $c.backup.enabled (eq (include "rampart.cnpgServerName" .) $src) -}}
{{- fail (printf "database.cnpg.backup.serverName is %q, the recovery source: a restored cluster must archive under another name (set backup.serverName)" $src) -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
What every process of Rampart must reach (NetworkPolicy egress rules): DNS, PostgreSQL and the object store.
*/}}
{{- define "rampart.dataEgress" -}}
# DNS
- to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: kube-system
  ports:
    - {port: 53, protocol: UDP}
    - {port: 53, protocol: TCP}
# PostgreSQL
- to:
    {{- if .Values.database.cnpg.enabled }}
    - podSelector:
        matchLabels:
          cnpg.io/cluster: {{ include "rampart.cnpgName" . }}
    {{- else }}
    {{- if not .Values.networkPolicy.database.to }}{{ fail "networkPolicy.database.to is required when database.cnpg.enabled=false" }}{{ end }}
    {{- toYaml .Values.networkPolicy.database.to | nindent 4 }}
    {{- end }}
  ports:
    - port: {{ .Values.networkPolicy.database.port }}
      protocol: TCP
# Object storage
- to:
    {{- if .Values.seaweedfs.enabled }}
    - podSelector:
        matchLabels:
          app.kubernetes.io/name: {{ include "rampart.name" . }}-objectstore
          app.kubernetes.io/instance: {{ .Release.Name }}
    {{- else }}
    {{- if not .Values.networkPolicy.objectStore.to }}{{ fail "networkPolicy.objectStore.to is required when seaweedfs.enabled=false" }}{{ end }}
    {{- toYaml .Values.networkPolicy.objectStore.to | nindent 4 }}
    {{- end }}
  ports:
    {{- if .Values.seaweedfs.enabled }}
    - port: 8333
    {{- else }}
    - port: {{ .Values.networkPolicy.objectStore.port }}
    {{- end }}
      protocol: TCP
{{- end }}

{{/*
The WASM modules to deliver, as YAML: all of parsers.modules, without those that have neither image nor SHA-256 and belong to
a parser that is switched off (D266). A module that is wanted and has none of the two stops the render, where it is used.
*/}}
{{- define "rampart.wasmModules" -}}
{{- $reports := .Values.parsers.defaultParsers | default dict -}}
{{- $sboms := (.Values.sbomParsers | default dict).defaultSBOMParsers | default dict -}}
{{- $out := dict -}}
{{- range $name, $m := .Values.parsers.modules -}}
{{- $set := ternary $sboms $reports (hasPrefix "sbom-" $name) -}}
{{- $own := index $set (trimPrefix "sbom-" $name) | default dict -}}
{{- $off := or (eq (toString $set.enabled) "false") (eq (toString $own.enabled) "false") -}}
{{- if or $m.image $m.sha256 (not $off) -}}
{{- $_ := set $out $name $m -}}
{{- end -}}
{{- end -}}
{{- toYaml $out -}}
{{- end -}}
