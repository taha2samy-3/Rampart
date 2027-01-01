{{/*
The pod of the server and of the workers (D243): one template, so that both have the same image, database, object store and
parser modules. .worker says which of the two it is. A worker gets no HTTP port, no access to
the Kubernetes API, and no settings of sign-in, feeds or the operator.
*/}}
{{- define "rampart.podTemplate" -}}
template:
  metadata:
    annotations:
      prometheus.io/scrape: "true"
      prometheus.io/port: "9090"
      prometheus.io/path: "/metrics"
      {{- if and (not .worker) (or .Values.provenance.trustedRoots .Values.provenance.existingConfigMap) }}
      # a change to the roots of trust restarts the pods, which read them at start
      checksum/provenance-roots: {{ printf "%s%s" .Values.provenance.trustedRoots .Values.provenance.existingConfigMap | sha256sum }}
      {{- end }}
      {{- with .Values.podAnnotations }}
      {{- toYaml . | nindent 6 }}
      {{- end }}
    labels:
      {{- if .worker }}
      {{- include "rampart.workerSelectorLabels" . | nindent 6 }}
      {{- else }}
      {{- include "rampart.selectorLabels" . | nindent 6 }}
      {{- end }}
      {{- with .Values.podLabels }}
      {{- toYaml . | nindent 6 }}
      {{- end }}
  spec:
    {{- with .Values.imagePullSecrets }}
    imagePullSecrets:
      {{- toYaml . | nindent 6 }}
    {{- end }}
    serviceAccountName: {{ include "rampart.serviceAccountName" . }}
    securityContext:
      {{- toYaml .Values.podSecurityContext | nindent 6 }}
    # D1: no Kubernetes API access unless the operator runs in this pod.
    automountServiceAccountToken: {{ and (not .worker) (or .Values.operator.enabled .Values.collector.enabled) }}
    {{- if .worker }}
    # Running jobs may finish: the time they get, and a little for the process itself.
    terminationGracePeriodSeconds: {{ add .Values.workers.stopTimeoutSeconds 30 }}
    {{- end }}
    initContainers:
      - name: wait-for-migrations
        image: "{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}"
        imagePullPolicy: {{ .Values.image.pullPolicy }}
        args: ["migrate", "wait", "--min-version={{ .Values.database.minSchemaVersion }}", "--timeout=300s"]
        env:
          {{- include "rampart.dbEnv" (dict "root" . "role" "runtime") | nindent 10 }}
        securityContext:
          {{- toYaml .Values.securityContext | nindent 10 }}
      {{- if eq (default "none" .Values.parsers.delivery.mode) "initContainer" }}
      {{- /* For a cluster whose runtime has no image volumes (containerd before 2.1): each module image is pulled by digest, its parser.wasm is
      taken out of it and its SHA-256 is checked here, before the server starts (it checks it again against the digest table). */}}
      - name: fetch-wasm-modules
        image: {{ required "parsers.delivery.fetcherImage is required with parsers.delivery.mode=initContainer" .Values.parsers.delivery.fetcherImage | quote }}
        imagePullPolicy: {{ default "IfNotPresent" .Values.parsers.delivery.pullPolicy }}
        command: ["/busybox/sh", "-c"]
        args:
          - |
            set -eu
            fetch() {
              name="$1"; image="$2"; want="$3"
              mkdir -p "/wasm/$name"
              crane export "$image" - | tar -xO parser.wasm > "/wasm/$name/parser.wasm.part"
              got=$(sha256sum "/wasm/$name/parser.wasm.part" | cut -d' ' -f1)
              if [ "$got" != "$want" ]; then
                echo "module $name: SHA-256 is $got, expected $want" >&2
                exit 1
              fi
              mv "/wasm/$name/parser.wasm.part" "/wasm/$name/parser.wasm"
              echo "fetched $name"
            }
            {{- range $name, $m := (include "rampart.wasmModules" . | fromYaml) }}
            {{- $img := required (printf "parsers.modules.%s.image is required with parsers.delivery.mode=initContainer" $name) $m.image }}
            {{- if not (regexMatch "^[^[:space:]@]+@sha256:[0-9a-f]{64}$" $img) }}{{- fail (printf "parsers.modules.%s.image (%q) must be pinned by @sha256:<64 hex>" $name $img) }}{{- end }}
            {{- $sum := required (printf "parsers.modules.%s.sha256 is required with parsers.delivery.mode=initContainer" $name) $m.sha256 }}
            {{- if not (regexMatch "^[0-9a-f]{64}$" $sum) }}{{- fail (printf "parsers.modules.%s.sha256 (%q) must be 64 lowercase hex characters" $name $sum) }}{{- end }}
            fetch {{ $name | quote }} {{ $img | quote }} {{ $sum | quote }}
            {{- end }}
        env:
          - name: HOME
            value: /tmp
        volumeMounts:
          - name: wasm-modules
            mountPath: /wasm
        securityContext:
          runAsNonRoot: true
          runAsUser: 65532
          allowPrivilegeEscalation: false
          capabilities:
            drop: ["ALL"]
          seccompProfile:
            type: RuntimeDefault
      {{- end }}
    containers:
      - name: {{ .Chart.Name }}
        image: "{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}"
        imagePullPolicy: {{ .Values.image.pullPolicy }}
        {{- if .worker }}
        args: ["-target=worker"]
        {{- else if .Values.workers.enabled }}
        # The jobs run in the worker Deployment (D243).
        args: ["-target=ingest-gateway,query-api,web-ui,operator,collector"]
        {{- else }}
        args: ["-target=all"]
        {{- end }}
        env:
          {{- include "rampart.dbEnv" (dict "root" . "role" "runtime") | nindent 10 }}
          - name: RAMPART_DATABASE_MAX_CONNS
            value: {{ .Values.database.maxConns | int | quote }}
          - name: RAMPART_DATABASE_SYSTEM_MAX_CONNS
            value: {{ .Values.database.systemMaxConns | int | quote }}
          # Migrations run in their own Job (D4), never in the application pod.
          - name: RAMPART_DATABASE_AUTO_MIGRATE
            value: "false"
          - name: RAMPART_OBJECT_STORAGE_ENDPOINT
            value: {{ if .Values.seaweedfs.enabled }}{{ printf "http://%s-objectstore:8333" (include "rampart.fullname" .) | quote }}{{ else }}{{ required "objectStorage.endpoint is required when seaweedfs.enabled=false" .Values.objectStorage.endpoint | quote }}{{ end }}
          {{- with .Values.objectStorage.externalEndpoint }}
          # Presigned upload URLs are signed for this address: what clients outside the cluster can reach.
          - name: RAMPART_OBJECT_STORAGE_EXTERNAL_ENDPOINT
            value: {{ . | quote }}
          {{- end }}
          - name: RAMPART_OBJECT_STORAGE_REGION
            value: {{ .Values.objectStorage.region | quote }}
          - name: RAMPART_OBJECT_STORAGE_USE_PATH_STYLE
            value: {{ .Values.objectStorage.usePathStyle | quote }}
          - name: RAMPART_OBJECT_STORAGE_ACCESS_KEY_FILE
            value: /etc/rampart/secrets/s3-access-key
          - name: RAMPART_OBJECT_STORAGE_SECRET_KEY_FILE
            value: /etc/rampart/secrets/s3-secret-key
          - name: RAMPART_OBJECT_STORAGE_BUCKET_RAW
            value: {{ .Values.objectStorage.bucketRaw | quote }}
          {{- if .worker }}
          - name: RAMPART_JOBS_PARALLEL_REPORTS
            value: {{ .Values.workers.parallelReports | quote }}
          - name: RAMPART_JOBS_STOP_TIMEOUT
            value: {{ printf "%vs" .Values.workers.stopTimeoutSeconds | quote }}
          {{- else }}
          {{- include "rampart.retentionEnv" . | nindent 10 }}
          {{- end }}
          # Analyzers on SBOMs: on upload, on request and on a schedule (docs/16 D143).
          - name: RAMPART_ANALYSIS_ENABLED
            value: {{ .Values.analysis.enabled | quote }}
          - name: RAMPART_ANALYSIS_MAX_AGE
            value: {{ .Values.analysis.maxAge | quote }}
          - name: RAMPART_ANALYSIS_MAX_IN_FLIGHT
            value: {{ .Values.analysis.maxInFlight | quote }}
          - name: RAMPART_ANALYSIS_VERSION_COMPARISON
            value: {{ .Values.analysis.versionComparison | default "ecosystem" | quote }}
          {{- if not .worker }}
          {{- if or .Values.provenance.trustedRoots .Values.provenance.existingConfigMap }}
          # Roots of trust for SLSA build provenance (D194). Without them uploads are refused with 503.
          - name: RAMPART_PROVENANCE_TRUSTED_ROOTS_FILE
            value: /etc/rampart/provenance/trusted_root.jsonl
          {{- end }}
          # AI assistants (D242). /mcp and /oauth are there only when it is on.
          - name: RAMPART_MCP_ENABLED
            value: {{ .Values.mcp.enabled | quote }}
          - name: RAMPART_MCP_CLIENT_DOCUMENTS
            value: {{ .Values.mcp.clientDocuments | quote }}
          # Threat intelligence (KEV, EPSS, optionally OSV). Needs egress, or a mirror set in the URLs below.
          - name: RAMPART_FEEDS_ENABLED
            value: {{ .Values.feeds.enabled | quote }}
          - name: RAMPART_FEEDS_INTERVAL
            value: {{ .Values.feeds.interval | quote }}
          {{- if .Values.feeds.defaultMirror.enabled }}
          # The chart creates a ClusterFeed, so the first sync waits for the operator to have read it (D257).
          - name: RAMPART_FEEDS_WAIT_FOR_RESOURCE
            value: "2m"
          {{- end }}
          {{- with .Values.feeds.kevUrl }}
          - name: RAMPART_FEEDS_KEV_URL
            value: {{ . | quote }}
          {{- end }}
          {{- with .Values.feeds.epssUrl }}
          - name: RAMPART_FEEDS_EPSS_URL
            value: {{ . | quote }}
          {{- end }}
          {{- with .Values.feeds.nvdUrl }}
          - name: RAMPART_FEEDS_NVD_URL
            value: {{ . | quote }}
          {{- end }}
          {{- with .Values.feeds.osvBaseUrl }}
          - name: RAMPART_FEEDS_OSV_BASE_URL
            value: {{ . | quote }}
          {{- end }}
          {{- with .Values.feeds.osvEcosystems }}
          - name: RAMPART_FEEDS_OSV_ECOSYSTEMS
            value: {{ join "," . | quote }}
          {{- end }}
          {{- end }}
          {{- if or (eq (default "none" .Values.parsers.delivery.mode) "imageVolume") (eq (default "none" .Values.parsers.delivery.mode) "initContainer") }}
          # The shipped parser modules, checked against a digest table at start-up (docs/35 B1).
          - name: RAMPART_WASM_DIR
            value: {{ .Values.parsers.delivery.mountPath | quote }}
          - name: RAMPART_WASM_DIGESTS
            value: /etc/rampart/wasm/digests.json
          {{- end }}
          - name: RAMPART_LOG_LEVEL
            value: {{ .Values.telemetry.logLevel | quote }}
          - name: RAMPART_LOG_FORMAT
            value: {{ .Values.telemetry.logFormat | quote }}
          {{- with .Values.telemetry.otlpEndpoint }}
          - name: RAMPART_TELEMETRY_OTLP_ENDPOINT
            value: {{ . | quote }}
          {{- end }}
          {{- if .worker }}
          - name: RAMPART_OPERATOR_MODE
            value: "off"
          {{- else }}
          - name: RAMPART_OPERATOR_MODE
            value: {{ ternary .Values.operator.mode "off" .Values.operator.enabled | quote }}
          # The operator's own identity (D1): the Lease namespace and the per-tenant secret-reader binding.
          - name: POD_NAMESPACE
            valueFrom: {fieldRef: {fieldPath: metadata.namespace}}
          - name: RAMPART_OPERATOR_SERVICE_ACCOUNT
            value: {{ include "rampart.serviceAccountName" . | quote }}
          - name: RAMPART_OPERATOR_SECRET_READER_CLUSTER_ROLE
            value: {{ printf "%s-tenant-secret-reader" (include "rampart.fullname" .) | quote }}
          # The pod gets its stop signal at the moment it leaves the Service, so it goes on answering for a little (D217).
          - name: RAMPART_SERVER_DRAIN_DELAY
            value: 5s
          {{- end }}
          # Browser sign-in (doc 14). The session key is generated once into a Secret and mounted as a file.
          - name: RAMPART_SERVER_PUBLIC_URL
            value: {{ .Values.server.publicUrl | quote }}
          {{- with .Values.server.trustedProxies }}
          - name: RAMPART_SERVER_TRUSTED_PROXIES
            value: {{ join "," . | quote }}
          {{- end }}
          - name: RAMPART_AUTH_SESSION_KEY_FILE
            value: /etc/rampart/secrets/session.key
          {{- if and .Values.auth.bootstrapAdmin.enabled (not .worker) }}
          # The first administrator (D3), like Argo CD's initial admin: created once at first start from a
          # generated Secret. With single sign-on configured it switches itself off unless keepEnabled.
          - name: RAMPART_AUTH_BOOTSTRAP_ADMIN_USERNAME
            value: {{ .Values.auth.bootstrapAdmin.username | quote }}
          - name: RAMPART_AUTH_BOOTSTRAP_ADMIN_PASSWORD_FILE
            value: /etc/rampart/secrets/admin-password
          - name: RAMPART_AUTH_BOOTSTRAP_ADMIN_KEEP_ENABLED
            value: {{ .Values.auth.bootstrapAdmin.keepEnabled | quote }}
          {{- end }}
          {{- if and .Values.auth.oidc.issuer (not .worker) }}
          - name: RAMPART_AUTH_OIDC_ISSUER
            value: {{ .Values.auth.oidc.issuer | quote }}
          - name: RAMPART_AUTH_OIDC_CLIENT_ID
            value: {{ required "auth.oidc.clientId is required with auth.oidc.issuer" .Values.auth.oidc.clientId | quote }}
          - name: RAMPART_AUTH_OIDC_CLIENT_SECRET_FILE
            value: /etc/rampart/secrets/oidc-client-secret
          - name: RAMPART_AUTH_OIDC_DEFAULT_ROLE
            value: {{ .Values.auth.oidc.defaultRole | quote }}
          {{- with .Values.auth.oidc.bindings }}
          - name: RAMPART_AUTH_OIDC_BINDINGS
            value: {{ range $i, $b := . }}{{ if $i }},{{ end }}{{ $b.kind }}:{{ $b.name }}={{ $b.role }}{{ end }}
          {{- end }}
          {{- end }}
        ports:
          {{- if not .worker }}
          - name: http
            containerPort: 8080
            protocol: TCP
          {{- end }}
          - name: ops
            containerPort: 9090
            protocol: TCP
        # doc 15 / D6: /healthz is liveness (no dependency checks), /readyz is readiness.
        livenessProbe:
          httpGet:
            path: /healthz
            port: ops
          initialDelaySeconds: 5
          periodSeconds: 10
        readinessProbe:
          httpGet:
            path: /readyz
            port: ops
          initialDelaySeconds: 5
          periodSeconds: 5
        resources:
          {{- toYaml (ternary (.Values.workers.resources | default .Values.resources) .Values.resources .worker) | nindent 10 }}
        securityContext:
          {{- toYaml .Values.securityContext | nindent 10 }}
        volumeMounts:
          - name: tmp
            mountPath: /tmp
          - name: secrets
            mountPath: /etc/rampart/secrets
            readOnly: true
          {{- if and .Values.feeds.plugins (not .worker) }}
          - name: feed-push-tokens
            mountPath: /var/run/rampart/feeds
            readOnly: true
          {{- end }}
          {{- if and .Values.feeds.tokenSecret (not .worker) }}
          - name: feed-secrets
            mountPath: /etc/rampart/feed-secrets
            readOnly: true
          {{- end }}
          {{- if and (not .worker) (or .Values.provenance.trustedRoots .Values.provenance.existingConfigMap) }}
          - name: provenance-roots
            mountPath: /etc/rampart/provenance
            readOnly: true
          {{- end }}
          {{- if or (eq (default "none" .Values.parsers.delivery.mode) "imageVolume") (eq (default "none" .Values.parsers.delivery.mode) "initContainer") }}
          - name: wasm-digests
            mountPath: /etc/rampart/wasm
            readOnly: true
          {{- end }}
          {{- if eq (default "none" .Values.parsers.delivery.mode) "initContainer" }}
          - name: wasm-modules
            mountPath: {{ .Values.parsers.delivery.mountPath | quote }}
            readOnly: true
          {{- end }}
          {{- if eq (default "none" .Values.parsers.delivery.mode) "imageVolume" }}
          {{- range $name, $m := (include "rampart.wasmModules" . | fromYaml) }}
          - name: {{ printf "wasm-%s" $name | trunc 63 | trimSuffix "-" }}
            mountPath: {{ printf "%s/%s" $.Values.parsers.delivery.mountPath $name }}
            readOnly: true
          {{- end }}
          {{- end }}
    volumes:
      {{- if and (not .worker) (or .Values.provenance.trustedRoots .Values.provenance.existingConfigMap) }}
      - name: provenance-roots
        configMap:
          name: {{ .Values.provenance.existingConfigMap | default (printf "%s-provenance-roots" (include "rampart.fullname" .)) }}
          items:
            - key: trusted_root.jsonl
              path: trusted_root.jsonl
      {{- end }}
      {{- if or (eq (default "none" .Values.parsers.delivery.mode) "imageVolume") (eq (default "none" .Values.parsers.delivery.mode) "initContainer") }}
      - name: wasm-digests
        configMap:
          name: {{ include "rampart.fullname" . }}-wasm-digests
      {{- end }}
      {{- if eq (default "none" .Values.parsers.delivery.mode) "initContainer" }}
      - name: wasm-modules
        emptyDir: {}
      {{- end }}
      {{- if eq (default "none" .Values.parsers.delivery.mode) "imageVolume" }}
      {{- range $name, $m := (include "rampart.wasmModules" . | fromYaml) }}
      {{- $img := required (printf "parsers.modules.%s.image is required with parsers.delivery.mode=imageVolume" $name) $m.image }}
      {{- if not (regexMatch "^[^[:space:]@]+@sha256:[0-9a-f]{64}$" $img) }}{{- fail (printf "parsers.modules.%s.image (%q) must be pinned by @sha256:<64 hex>" $name $img) }}{{- end }}
      - name: {{ printf "wasm-%s" $name | trunc 63 | trimSuffix "-" }}
        image:
          reference: {{ $img | quote }}
          pullPolicy: {{ default "IfNotPresent" $.Values.parsers.delivery.pullPolicy }}
      {{- end }}
      {{- end }}
      {{- if and .Values.feeds.tokenSecret (not .worker) }}
      - name: feed-secrets
        secret:
          secretName: {{ .Values.feeds.tokenSecret | quote }}
          defaultMode: 0440
      {{- end }}
      {{- if and .Values.feeds.plugins (not .worker) }}
      - name: feed-push-tokens
        projected:
          sources:
            {{- range .Values.feeds.plugins }}
            - secret:
                name: {{ .tokenSecret }}
                items: [{key: token, path: {{ .name }}/token}]
            {{- end }}
      {{- end }}
      - name: tmp
        emptyDir: {}
      - name: secrets
        projected:
          sources:
            - secret:
                name: {{ .Values.auth.session.existingSecret | default (printf "%s-session" (include "rampart.fullname" .)) }}
                items: [{key: session.key, path: session.key}]
            - secret:
                name: {{ if .Values.seaweedfs.enabled }}{{ .Values.seaweedfs.existingSecret | default (printf "%s-objectstore" (include "rampart.fullname" .)) }}{{ else }}{{ required "objectStorage.existingSecret (keys accessKey, secretKey) is required when seaweedfs.enabled=false" .Values.objectStorage.existingSecret }}{{ end }}
                items:
                  - {key: accessKey, path: s3-access-key}
                  - {key: secretKey, path: s3-secret-key}
            {{- if and .Values.auth.bootstrapAdmin.enabled (not .worker) }}
            - secret:
                name: {{ .Values.auth.bootstrapAdmin.existingSecret | default (printf "%s-admin" (include "rampart.fullname" .)) }}
                items: [{key: password, path: admin-password}]
            {{- end }}
            {{- if and .Values.auth.oidc.issuer (not .worker) }}
            - secret:
                name: {{ required "auth.oidc.clientSecretName is required with auth.oidc.issuer" .Values.auth.oidc.clientSecretName }}
                items: [{key: {{ .Values.auth.oidc.clientSecretKey }}, path: oidc-client-secret}]
            {{- end }}
    {{- with .Values.nodeSelector }}
    nodeSelector:
      {{- toYaml . | nindent 6 }}
    {{- end }}
    {{- with .Values.affinity }}
    affinity:
      {{- toYaml . | nindent 6 }}
    {{- end }}
    {{- with .Values.topologySpreadConstraints }}
    topologySpreadConstraints:
      {{- toYaml . | nindent 6 }}
    {{- end }}
    {{- with .Values.tolerations }}
    tolerations:
      {{- toYaml . | nindent 6 }}
    {{- end }}
{{- end }}
