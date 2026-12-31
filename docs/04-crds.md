# 04 — Custom Resource Definitions

> Scope note ([16-implementation-decisions.md](16-implementation-decisions.md) D29): v1.0 ships `Tenant`, `Application`, `ScanSource`, `Connector`, `SLAPolicy`, `RiskPolicy`, `IdentityProvider`, `AccessBinding` and `ReportIngest`. The other kinds described here are designed now and delivered after v1.0, except `IntegrationPackage`, which arrives in Phase 3 (mappings and declarative connectors) and Phase 4 (WebAssembly plugins). Deletion behaviour, status throttling and tenant binding rules are in D20 and D21.

![CRDs and the control plane](images/crd-control-plane.svg)

API group: `rampart.aspm.dev`, versions `v1alpha1` (every kind, and the one that is stored) and `v1beta1` (the kinds of section 7). All resources are namespaced unless prefixed with `Cluster`. The namespace maps to a tenant (label `rampart.aspm.dev/tenant: <slug>`).

**Rule of thumb** (see [adr/0001](adr/0001-crds-for-config-not-findings.md)): a CRD holds *desired state* and *bounded summaries*. Findings, occurrences, vulnerabilities and audit rows live in Postgres. No CR may grow with the number of findings.

Every CRD:
- has `spec` and a `status` subresource with `conditions[]` (`metav1.Condition`: `Ready`, `Synced`, `Degraded`) and `observedGeneration`;
- is validated with OpenAPI schema + CEL `x-kubernetes-validations` (no admission webhooks);
- is reconciled by the operator into Postgres config tables keyed by `(tenant, kind, namespace, name)`; the uid is an attribute, so re-applying from Git re-attaches to the same rows;
- gets a finalizer `rampart.aspm.dev/finalizer` when deletion needs cleanup (e.g. deregistering a Jira webhook).

## 1. Inventory

### `Application`
Maps business context and Kubernetes workloads to an application.

```yaml
apiVersion: rampart.aspm.dev/v1beta1
kind: Application
metadata:
  name: payments-api
  namespace: team-payments            # tenant namespace
spec:
  displayName: Payments API
  hierarchy: [fintech, payments]      # path under the tenant's HierarchyNode tree (created on demand)
  owners:
    - team: payments-core
    - user: alice@example.com
  businessCriticality: critical       # critical|high|medium|low
  internetFacing: true
  dataClassification: [pci, pii]
  complianceScope: [pci-dss, soc2]   # labels a ComplianceFramework's appliesTo.complianceScope selects (D102, docs/27)
  compensatingControls: [waf, apiGateway]   # waf | apiGateway | mtls | privateNetwork (D55)
  lifecycle: production
  services:
    - name: api
      kind: api
    - name: worker
      kind: worker
  environments:
    - name: prod
      kind: prod
      internetFacing: true
    - name: staging
      kind: staging
  selectors:                          # how assets attach automatically
    repositories:
      - url: https://github.com/example/payments-api
    images:
      - repository: ghcr.io/example/payments-api   # exact key, or a prefix ending in * (D56)
    workloads:                        # not built, and refused (D56). A label on the workload does it: see ClusterScanSource
      - cluster: prod-eu
        namespaceSelector: {matchLabels: {app.kubernetes.io/part-of: payments}}
        labelSelector: {matchLabels: {app.kubernetes.io/name: payments-api}}
        environment: prod
  tags: [tier-1]
status:
  observedGeneration: 3
  conditions:
    - type: Ready
      status: "True"
      reason: Reconciled
      lastTransitionTime: "2026-11-10T10:00:00Z"
  applicationId: 019321f0-...
  assets: {repositories: 1, images: 14, workloads: 6, packages: 412}
  findings: {critical: 2, high: 11, medium: 40, low: 93, info: 10}   # open only
  riskScore: 742
  postureBand: high
  lastIngest: "2026-11-10T09:58:12Z"
```

Printer columns: `Criticality`, `Risk`, `Critical`, `High`, `Ready`, `Age`.

CEL rules: `environments` names unique; `businessCriticality` immutable only if `spec.lockCriticality` (optional); `selectors.workloads[*].cluster` must reference a `ScanSource` of type `kubernetes` (checked in reconcile, reported as `Ready=False/UnknownCluster`).

### `HierarchyNode` (optional, for explicit trees)
```yaml
kind: HierarchyNode
spec:
  parent: fintech          # name of another HierarchyNode in the namespace, or empty for root
  slug: payments           # this node's part of the path; the name of the resource when left out
  displayName: Payments
  tags: [bu:fintech]
status: { path: fintech.payments, applications: 7, riskScore: 610 }
```
Applications may also create nodes implicitly through `spec.hierarchy`. A resource takes such a node over and gives it a name and tags. A dash in a name becomes an underscore in the path, in both.

`parent` and `slug` do not change: applications and access bindings name the path. `Ready` is `False` with `ParentNotFound` (it is tried again), `PathTaken` or `Moved`. The status counts the applications under the node and gives the highest risk score of their open findings, at most five minutes late (D244).

## 2. Sources and ingestion

### `ScanSource`
Where reports come from and how to map them.

```yaml
kind: ScanSource
metadata: {name: github-actions, namespace: team-payments}
spec:
  type: ci                       # ci | apiPull | kubernetes | registry | webhook
  scannerFamily: ""              # optional fixed family; else auto-detected per upload
  defaultApplication: payments-api
  mapping:                       # derive application/asset/environment from upload context
    applicationFrom: context.repository          # CEL over upload context
    environmentFrom: 'context.branch == "main" ? "prod" : "staging"'
  ingestionPolicy:
    minimumSeverity: low         # below it: no new finding, none reopened; an existing one is refreshed, not closed (D224)
    closeOldFindings: true       # false: what is no longer reported stays open, marked as no longer detected
    closeScope: asset            # the only value (D224)
    doNotReactivate: false       # true: a fixed finding stays fixed when it is reported again
    fieldMerge: scanner          # scanner | keep (which side wins for text and severity on update)
    maxClosePercent: 50          # hold the close step above this share of a scope
    maxReportBytes: 536870912    # lowers ingest.maxReportBytes for this source; cannot raise it
    maxSilenceDays: 3            # tell the tenant, once, when a tool that reported on an application sends nothing for so long (D267); unset: nobody is told
    acceptedFormats: [sarif, trivy, cyclonedx]   # names of Parser resources ("sbom-" may be left out); empty: any
  trackedRefs: [main, "release/*"]   # other branches produce ephemeral runs for the CI gate only
  tokenSecretRef:                # the operator mints an ingest token into this Secret if absent
    name: github-actions-rampart-token
status:
  conditions: [...]
  sourceId: 0193...
  lastIngest: "2026-11-10T09:58:12Z"           # rolling counters are Prometheus metrics, not status
```

`type: apiPull`:
```yaml
spec:
  type: apiPull
  connector: sonarqube            # name of a Connector in the namespace
  schedule: "0 */6 * * *"
  pull: {projectKeys: [payments-api]}
```

`type: kubernetes` is not built: a tenant cannot name a cluster of its own to read. The reports in the cluster Rampart runs in are read through a `ClusterScanSource`.

### `ClusterScanSource`
Reports that tools keep as resources in this cluster, such as those of the Trivy Operator or of a policy engine. Cluster-scoped, so only a platform administrator makes one: it reads across namespaces (D20, D236). Rampart knows no tool; the resource names the API and the `ClusterParser` that reads it. The server also needs the permission: `collector` in the Helm values ([37-helm-values.md](37-helm-values.md)).

```yaml
kind: ClusterScanSource
metadata: {name: cluster-scanners}
spec:
  cluster: prod-eu               # part of the name of every workload; another name is another cluster
  interval: 5m                   # 1m to 24h; only what changed is read
  reports:
    - group: aquasecurity.github.io
      version: v1alpha1
      resources: [vulnerabilityreports, configauditreports, exposedsecretreports, rbacassessmentreports]
      parser: trivyoperator
    - group: wgpolicyk8s.io
      version: v1alpha2
      resources: [policyreports, clusterpolicyreports]
      parser: policyreport
  runningImages: true            # read the pods too: which workload runs which image, and from which commit; default false
  tenants:                       # only for namespaces that no tenant owns; the first match counts
    - tenant: platform
      namespaceSelector: {matchLabels: {team: platform}}
  clusterReportsTenant: platform # reports about the cluster itself; without it they are not read
  ingestionPolicy: {minimumSeverity: medium}   # as in a ScanSource, without trackedRefs
  suspend: false                 # true: nothing is read and nothing is closed
status:
  conditions: [{type: Ready, status: "True", reason: PartlyRead, message: "policyreports.wgpolicyk8s.io: NotInCluster ..."}]
```

- **Whose findings.** The namespace's tenant (`Tenant.spec.namespaces`), else the first rule of `tenants`. The reports of a namespace that belongs to nobody are counted in the status and not read.
- **Which asset.** The workload at the top of the owners: a report about a ReplicaSet is about its Deployment. The asset has the type `workload` and the key `cluster/namespace/Kind/name`. A report without an owner is about its namespace, or about the cluster.
- **Which application.** The label `rampart.aspm.dev/application` on the workload, else on the namespace, with the application's slug. Without one, or when there is no such application, the findings are in Unassigned.
- **When findings close.** When a new report no longer has them, as with an upload. When the workload is deleted, with the resolution `deleted_asset`. A report that is missing while its workload is there closes nothing.
- **What runs** (`runningImages`, D238). Each look lists the pods and keeps the images of each workload, with the digest that the node pulled. An application and a finding show them with the commit they were built from. `reports` may then be left out. It needs the permission `collector.runningImages`. The workload's label names the application here too; provenance that was sent to an application, and the image's own scans, do it without a label.
- **Deleting it** stops the reading. Its findings stay open, and what it saw running is forgotten.

### `ReportIngest`
A declarative request to ingest one report that is **already in object storage**, created by users or GitOps. API uploads do not create this resource; they exist only as `ingest_run` rows (see [16-implementation-decisions.md](16-implementation-decisions.md) D1). The object key must lie inside the tenant's own prefix.

```yaml
kind: ReportIngest
metadata:
  name: payments-api-trivy-20261110-0958
  namespace: team-payments
  labels: {rampart.aspm.dev/source: github-actions}
spec:
  source: github-actions
  format: auto                        # auto | sarif | cyclonedx | spdx | openvex | trivy | grype | ...
  object:
    bucket: rampart-raw
    key: tenants/0193a1c2-.../reports/payments-api-trivy.json   # must lie under tenants/<tenant id>/ (D20)
    sha256: 9f2c...
  context:
    repository: https://github.com/example/payments-api
    branch: main
    commit: 1a2b3c
    imageDigest: sha256:abcd...
    environment: prod
    buildId: "4821"
    pipelineUrl: https://github.com/example/payments-api/actions/runs/4821
  ttlSecondsAfterFinished: 604800
status:
  phase: Completed                     # Queued | Parsing | Merging | Enriching | Scoring | Completed | CompletedWithErrors | Failed | Stale
  ingestRunId: 0193...
  scannerFamily: trivy
  scannerVersion: 0.62.1
  stats: {parsed: 318, created: 4, updated: 2, untouched: 300, reactivated: 1, closed: 11, skipped: 0}
  startedAt: ...
  finishedAt: ...
  conditions:
    - {type: Succeeded, status: "True", reason: Completed}
  findingsURL: https://rampart.example.com/t/team-payments/ingests/0193...
```

CEL: `spec.object` immutable after creation; `spec.object.sha256` matches `^[a-f0-9]{64}$`; `spec.format` in enum. The operator enqueues the parse job (idempotent on `uid`) and mirrors River job status back. With a TTL the operator deletes finished CRs; the `IngestRun` row in Postgres remains.

### `IntegrationPackage` / `ClusterIntegrationPackage`
Adds an integration without changing the core: a declarative parser mapping, a declarative API source, tracker or notifier, a WebAssembly parser plugin, or a gRPC plugin. Namespaced packages (tenant admins) are limited to the data-only runtimes `mapping` and `declarative`; cluster-scoped packages (platform admins) may also use `wasm` and `grpc` and must be signed. Used through `ScanSource.spec.scannerFamily: <name>` or `Connector.spec.type: plugin`. Full reference: [19-integration-sdk.md](19-integration-sdk.md).

### `ClusterParser` / `Parser` ("All Come In Front Door", docs/29, D127)
Every parser in Rampart is represented as a CRD resource. `ClusterParser` is cluster-scoped and provides standard or cluster-wide parsers (shipped by default in the Helm chart under `templates/clusterparsers.yaml`). `Parser` is namespaced and allows tenants to introduce or override custom scanners.

Supported runtimes:
- `native`: Wraps compiled streaming Go parsers for zero key regression and high throughput.
- `lua`: Sandboxed in-process Lua scripts via `gopher-lua` (JSON decode/encode, `emit` callback, safe sandboxed environment). `limits.timeoutSeconds` stops a script that works longer (five minutes when not set; saving findings does not count), and `limits.maxMemoryMB` one that makes the memory of the server grow by more (D278).
  - A script defines `parse(input, emit, scanner)`. `emit(finding)` takes a table with the fields of a finding under the names that a WASM parser writes: `rule_id`, `rule_name`, `rule_description`, `title`, `description`, `severity`, `tool_severity`, `category`, `scanner_family`, `scanner_name`, `scanner_version`, `tool_record_id`, `cwes`, `vuln_ids`, `cvss_vector`, `secret_value`, `secret_verified`, `vex`, `attributes`, `raw_payload` and `location` with `code`, `package`, `web`, `resource` and `image` (D286). The names are those of `internal/domain/contract.go` and `location.go`.
  - A place can be written flat too: `file` (or `path`), `line`, `end_line`, `snippet`; `purl`, `package`, `installed_version`, `fixed_version`; `url`, `method`, `param`; and `cve`.
  - A field of the wrong kind, such as a text for a line number, makes that finding an error of the run. The other findings are read, and the report closes nothing.
  - `scanner(family, version)` names a tool whose results were read to the end, also when it found nothing. Without it a report without findings closes only what has the parser's own name.
- `wasm`: Sandboxed WebAssembly execution via `wazero` for compiled binary filters (WASI stdin -> stdout JSONL). Runs safely in air-gapped / offline enterprise environments with zero network syscalls. `limits.maxMemoryMB` (1024 when not set, at most 4095) and `limits.timeoutSeconds` (the 30 minutes of the job when not set) stop one that takes more. One that hangs in a loop is stopped when its report is read for the second time (D285).
- `mapping`: Declarative CEL mapping expressions.

```yaml
# Example 1: Cluster-wide native parser (wrapping compiled engine)
apiVersion: rampart.aspm.dev/v1alpha1
kind: ClusterParser
metadata:
  name: sarif
spec:
  version: "2.1.0"
  family: sarif
  category: sast
  runtime: native
  native: sarif
  description: "Streaming SARIF 2.1.0 parser with Semgrep, Trivy, Gitleaks enrichers"
  detect:
    filenames: ["*.sarif", "*sarif*.json"]
    probes:
      - jsonHasKeys: ["runs"]
---
# Example 2: a Lua parser of your own, for every tenant
apiVersion: rampart.aspm.dev/v1alpha1
kind: ClusterParser
metadata:
  name: custom-linter
spec:
  version: "1.0.0"
  family: custom-linter
  category: sast
  runtime: lua
  detect:
    filenames: ["*linter*.json"]
  script: |
    function parse(input, emit, scanner)
      local report = json.decode(input)
      for _, item in ipairs(report.results or {}) do
        emit({
          rule_id = item.check_id,
          title = item.message,
          severity = item.level,
          location = {code = {file_path = item.path, start_line = item.start_line}}
        })
      end
      scanner("custom-linter", report.version)
    end
---
# Example 3: Air-Gapped Sandboxed WASM parser (OCI artifact)
apiVersion: rampart.aspm.dev/v1alpha1
kind: ClusterParser
metadata:
  name: proprietary-scanner
spec:
  version: "1.2.0"
  family: proprietary
  category: sast
  runtime: wasm
  source:
    oci: "registry.internal.local/parsers/proprietary-scanner:1.2.0"
  limits:
    maxMemoryMB: 128
    timeoutSeconds: 300
  detect:
    filenames: ["proprietary-report.json"]
    probes:
      - jsonHasKeys: ["proprietary_scan_id"]
```

## 3. Policies

### `DedupPolicy` / `ClusterDedupPolicy`
Makes one issue of what several tools report about the same flaw of the same asset (D237). Without one, each tool's finding is an issue of its own, and the page of a finding names the others.
```yaml
apiVersion: rampart.aspm.dev/v1alpha1
kind: DedupPolicy            # ClusterDedupPolicy: for the tenants without one of their own
metadata: {name: one-issue, namespace: payments}
spec:
  crossTool:
    enabled: true            # default false
    categories: [sca, sast]  # default [sca]
```
| Category | The same issue is |
|---|---|
| `sca` | the same vulnerability, after aliases, in the same package |
| `sast` | the same CWE in the same file and function, when each tool found one place in it. A report that names no function is not compared |

One finding stands for the group. The others become `duplicate`, with `cross_tool: aside` and the id of the first, and are not counted, ticketed or given to the CI gate. See [05-ingestion-and-dedup.md](05-ingestion-and-dedup.md) section 4.

A tenant's own policy comes before the cluster's, and the first by name is used. The Policies page says which. A policy that is applied, changed or deleted reaches the findings that are there within a minute, and `enabled: false` gives back what was set aside.

Not built: `scope`, `families`, `normalizers` and rules in CEL. The fields of a fingerprint are fixed ([16-implementation-decisions.md](16-implementation-decisions.md) D11), and a policy that names one of these is refused.

### `RiskPolicy` / `ClusterRiskPolicy`
This is the shape the server accepts and runs (`internal/risk/policy.go`, D62, D63). A policy that lists `factors` replaces the whole built-in list, so a tenant restates every factor it wants to keep; omit `factors` to keep the built-in ones. Unknown fields are refused, and each `when` is compiled and probed at apply time, so a misspelled variable is an error then, not a silent `false` later. The built-in list is in [06-risk-and-sla.md](06-risk-and-sla.md) section 2 (which also lists three factors that are not built, see docs/36 section 5); a full worked example with its scores is in [36-application-context-and-scoring.md](36-application-context-and-scoring.md) section 15 and [examples/payments-scoring/](examples/payments-scoring/).
```yaml
kind: RiskPolicy
spec:
  base: {critical: 600, high: 400, medium: 200, low: 80, info: 10}
  factors:                      # name, when (CEL, must be a boolean), points; reason and group are optional
    - {name: KEV, when: "vuln.kev", points: 300, group: threat}
    - {name: EPSS_HIGH, when: "vuln.epss >= 0.5", points: 150, group: threat}
    - {name: EPSS_MODERATE, when: "vuln.epss >= 0.1 && vuln.epss < 0.5", points: 60, group: threat}
    - {name: EXPLOIT_WEAPONIZED, when: 'vuln.exploit_maturity == "weaponized"', points: 120, group: threat}
    - {name: INTERNET_FACING, when: "app.internet_facing", points: 100, group: context}
    - {name: SENSITIVE_DATA, when: 'app.data_classification.exists(d, d in ["pci", "pii", "phi"])', points: 80, group: context}
    - {name: APP_CRITICAL, when: 'app.criticality == "critical"', points: 100, group: context}
    - {name: COMPENSATING_CONTROL, when: 'finding.category == "dast" && app.compensating_controls.exists(c, c in ["waf", "api_gateway"])', points: -80, group: reduction}
  bands: {critical: 800, high: 600, medium: 300}             # lower bounds; low is everything below medium; the score is clamped to 0..1000
```
The variables a `when` can read are `finding.{severity, category, rule_id, scanner, cwes, secret_verified, track}`, `vuln.{id, kev, epss, exploited, exploited_sources, exploit_maturity, automatable, technical_impact}` and `app.{criticality, internet_facing, data_classification, compensating_controls}`. An earlier version of this page showed `vuln.epss.score`, `app.business_criticality`, `finding.reachability`, `env.internet_facing` and `recomputeOn`; none of them exists, and the example was refused by the server. Reachability and "fix available" are not scoring inputs in this version (docs/36 section 5).

### `SLAPolicy` / `ClusterSLAPolicy`
```yaml
kind: SLAPolicy
spec:
  matrix:                       # days; rows = risk band, columns = application criticality
    critical: {critical: 3,  high: 7,   medium: 14,  low: 30}
    high:     {critical: 7,  high: 14,  medium: 30,  low: 60}
    medium:   {critical: 30, high: 45,  medium: 90,  low: 120}
    low:      {critical: 90, high: 120, medium: 180, low: 365}
  caps:
    kevDueDate: true            # never later than CISA due date
    maxDays: 365
  startFrom: firstSeen          # firstSeen | verified
  restartOnReactivation: true
  pauseDuringRiskAcceptance: true
  businessDays: false
  notify:
    beforeBreach: [7d, 1d]
    onBreach: true
```

**Decisions** (D239). A policy can have a table that says when to act. It is looked at before the matrix, from the top, and the first row whose condition holds counts.

```yaml
kind: SLAPolicy
spec:
  decisions:
    when: vuln.id.startsWith("CVE-")     # which findings it is about; without it, all
    table:
      - name: act                        # kept on the finding; the filter is decision:act
        title: Act
        when: vuln.kev && app.internet_facing
        days: 3
        reason: Exploited, and exposed.
      - name: attend
        when: vuln.automatable == "yes"  # neither days nor noDeadline: the matrix says the deadline
      - name: later
        when: "true"
        noDeadline: true
```

- A condition reads the same variables as a `RiskPolicy`. `vuln.automatable` is `yes`, `no` or empty, and `vuln.technical_impact` is `partial`, `total` or empty: what CISA answered about the CVE. Empty means that it has not. The policy says what that counts as.
- `days` counts from `startFrom`. `kevDueDate` still brings the deadline forward, also for a row without one. `maxDays` is about the matrix only.
- A finding that no row holds for has no decision, and keeps the matrix. So does one whose condition cannot be worked out; its score then names the error.
- A table with a misspelt field, a condition that is not true or false, or two rows of one name is refused, and the status says which row.
- Two tables are ready in `deploy/presets`: `cisa-bod-26-04` and `cisa-ssvc`.

### `AutomationPolicy` / `ClusterAutomationPolicy`
```yaml
apiVersion: rampart.aspm.dev/v1alpha1
kind: AutomationPolicy               # ClusterAutomationPolicy for every tenant
metadata: {name: test-code, namespace: payments}
spec:
  enabled: true
  description: Test code is never shipped to a customer.
  mode: simulate                     # the default: record what it would do; enforce does it
  triggers: [finding.created]        # the default; also finding.updated, finding.reopened, finding.sla_breached
  priority: 100                      # 0 to 1000, a lower number runs first, then the name decides
  stop: false                        # true: when it is enforced and matches, no later policy looks at the finding in that scan
  condition: finding.category == "sast" && finding.file.startsWith("test/")
  actions:                           # at least one
    setState:
      state: out_of_scope            # open, under_investigation, affected, not_affected or out_of_scope
      note: Test code, not shipped   # required
    # setState of not_affected also needs justification, and may have impactStatement
    # setSeverity: {severity: low, reason: Not reachable}
    # setOwner: platform@example.com # a member of the tenant
    addTags: [test-code]
    # notify: {connectors: [slack-appsec], message: Rotate the credential today}
    # failGate: {reason: No new secrets in this product} # not with a setState that decides the finding
```
A policy runs when a scan is merged (D228), and with `finding.sla_breached` when a deadline passes. Start with `simulate`, read what it would do on the Policies page, then set `enforce`. An enforced policy acts once on a finding. It does not replace a decision or a severity override that is already there. Its changes are in the timeline of the finding as `policy:<namespace>/<name>`, or `policy:cluster:<name>`.

| Trigger | When the policy looks at a finding |
|---|---|
| `finding.created` | a scan reports it for the first time |
| `finding.updated` | a later scan changed it, or it was fixed and is back |
| `finding.reopened` | it was fixed and a scan reports it again |
| `finding.sla_breached` | its deadline passed; the sweep runs every 15 minutes |

`notify` tells people in one message for all the findings the policy matched in a scan (D230). The message is always in Rampart. `connectors` names the connectors that send it too, whatever their routing says. Without names it goes to every connector whose routing takes the event `automation_policy`. A pull request tells nobody. To escalate, write another policy with `finding.sla_breached`, because one policy acts once on a finding.

`failGate` makes `POST /gate` fail for a finding that is new in the build, whatever its severity, and shows the reason in the pipeline. It is judged on a pull request too. In `simulate` mode it only records the match.

| `finding.` | What it is |
|---|---|
| `category`, `severity`, `tool_severity`, `risk_band`, `risk_score`, `state` | as on the finding; `tool_severity` is the word of the tool |
| `scanner`, `rule_id`, `title`, `cwes` | what the scanner reported; `cwes` is a list of numbers |
| `vulnerability`, `kev`, `fixed_version` | the CVE or advisory id, whether it is known to be exploited, and the version with the fix; empty when there is none |
| `file`, `purl`, `image`, `track` | where it is; `track` is the branch or the release line |
| `tags`, `owner`, `codeowners` | who has it; a list, an e-mail and a list. `codeowners` is empty on a new finding, because the file is matched after the merge |
| `secret_verified`, `reopened`, `age_days` | whether a leaked credential works, how often it came back, and whole days since it was first reported |

`app` is the same as in a `RiskPolicy`. A misspelt field is refused when the policy is applied. Examples:

```
finding.category == "secret" && finding.secret_verified
finding.fixed_version == "" && !finding.kev && app.criticality == "low"
"legacy" in finding.tags && finding.risk_band != "critical"
```

### `ComponentPolicy` / `ClusterComponentPolicy`
```yaml
apiVersion: rampart.aspm.dev/v1alpha1
kind: ComponentPolicy                # ClusterComponentPolicy for every tenant
metadata: {name: strong-copyleft-in-production, namespace: payments}
spec:
  enabled: true                      # false closes the policy's findings, as deleting it does
  description: Ask legal before you ship this licence.
  mode: enforce                      # audit (the default): the findings are info
  category: license                  # license or supply_chain (the default)
  severity: high                     # of an enforced policy; medium by default
  title: Strong copyleft licence     # the component's name and version follow
  condition: >-
    "strong-copyleft" in component.licenseGroups && component.scope != "excluded" && app.environment == "production"
```
A component the condition is true for is a finding of the scanner `policy:<name>` (`policy:<namespace>/<name>` for a tenant's). One policy has one condition; several rules are several policies (D202).

| `component.` | What it is |
|---|---|
| `purl`, `purlBase`, `name`, `version`, `type`, `scope`, `direct`, `supplier`, `cpe` | as the SBOM states them; empty when it does not |
| `hashes` | a map; test the key first: `"SHA-256" in component.hashes && ...` |
| `license`, `licenses`, `licenseExpression` | the text of the SBOM, the SPDX ids in it, and one expression when all of it is recognised |
| `licenseGroups` | the `LicenseGroup`s it is in: the name, or `namespace/name` for a tenant's |
| `internal` | one of `Tenant.spec.internalPackages` |
| `latestVersion`, `outdated` | from the package registries: `current`, `major`, `minor`, `patch`, `behind`; empty when unknown |
| `ageDays` | whole days since the installed version was published, from the package registries; `-1` when unknown |

`app` is the same as in a `RiskPolicy`. Read an attribute with `attr(app.attributes, "key", "")`. Examples:

```
component.purlBase in ["pkg:npm/event-stream", "pkg:npm/flatmap-stream"]
component.outdated == "major" && component.direct
component.license == "" && !component.internal
component.ageDays > 1095 && component.outdated in ["major", "behind"]
component.ageDays >= 0 && component.ageDays < 7
```

### `Policy` (automation / auto-triage / gates)
```yaml
kind: Policy
metadata: {name: auto-accept-test-fixtures}
spec:
  mode: enforce                        # enforce | simulate
  trigger: finding.created             # finding.created | finding.updated | ingest.completed | gate.evaluated | schedule
  match: |
    finding.category == "secret" && finding.location.file.matches("^(test|fixtures)/")
  actions:
    - setState: {state: not_affected, justification: vulnerable_code_not_present, note: "test fixture"}
    - addTags: [auto-triaged]
---
kind: Policy
metadata: {name: ticket-critical-prod}
spec:
  trigger: finding.updated
  match: 'finding.risk_band == "critical" && env.kind == "prod" && finding.ticket_count == 0'
  actions:
    - createTicket: {connector: jira-sec, project: SEC, issueType: Bug, assigneeFrom: app.owners[0]}
    - notify: {connector: slack-appsec, channel: "#appsec-critical"}
---
kind: Policy
metadata: {name: ci-gate}
spec:
  trigger: gate.evaluated
  match: 'gate.new_findings.exists(f, f.risk_band in ["critical","high"] && f.state == "open")'
  actions:
    - failGate: {reason: "New critical/high findings"}
status: {evaluations24h: 1032, matched24h: 12, lastError: ""}
```

### `RetentionPolicy` / `ClusterRetentionPolicy`
```yaml
kind: RetentionPolicy
metadata: {name: default, namespace: team-payments}
spec: {occurrencesDays: 180, rawReportsDays: 90, secretReportsDays: 7, resolvedFindingsDays: 730, runResultsDays: 30, sboms: {keepPerTrack: 50, maxAgeDays: 400}}
---
kind: ClusterRetentionPolicy
metadata: {name: default}
spec: {eventsDays: 730, auditDays: 2555}   # and any of the above, for every tenant
```
Each period is the tenant's if its policy sets it, else the cluster policy's, else the configuration's (`retention.*`). `0` keeps for ever. `eventsDays` and `auditDays` are refused in a `RetentionPolicy`: these logs are dropped by months that all tenants share. Minimums and the reasons for them are in [16](16-implementation-decisions.md) D53, the rest in D244.

Of several policies at one level the one named `default` is in force, else the first by name; the others say `Ready=False`, `NotInForce`. `retention.enabled: false` in the configuration deletes nothing, whatever a resource says. **Deleting a policy brings the shorter periods of the level above back at the next sweep.**

### `Exception`

Accepts the risk of every finding that matches a condition, until a date (D231). It is namespaced: a tenant accepts its own risks, and there is no cluster kind.
```yaml
apiVersion: rampart.aspm.dev/v1alpha1
kind: Exception
metadata: {name: internal-admin, namespace: team-payments}
spec:
  condition: finding.severity == "low" && !app.internet_facing   # the same fields as in an AutomationPolicy
  justification: The admin tools are reachable only over the VPN # required; the approver and an auditor read it
  # impactStatement: What could happen, and to whom
  owner: alice@example.com            # a member of the tenant, who answers for the risk
  expiresAt: "2027-01-31T00:00:00Z"   # required, and at most riskAcceptanceMaxDays of the tenant from now
  onExpiry: reactivate                # or notify_only: the findings stay accepted, and people are told
  restartSlaOnExpiry: false           # true: each deadline starts again. false: the time it was accepted is not counted
  maxFindings: 100                    # 1 to 1000
```
The server makes one risk acceptance from it ([06](06-risk-and-sla.md) section 6), within half a minute:

- When the tenant asks for approval, it waits on the Workflow page. A maintainer of the whole tenant decides, because an exception also takes findings that are still to come. The owner counts as the one who asked and cannot approve it.
- Once it is approved it accepts the active findings that match, and a scan accepts new ones as it reports them. The CI gate, also that of a pull request, does not count those as new.
- A finding that no longer matches, for example because its severity rose, goes back to where it was. A scan does this for the findings it changes, and every 15 minutes all are compared.
- What a person decides stays. A finding that someone reopened is not accepted again by the same exception, and one that is under another risk acceptance stays there. An exception that someone revoked or rejected stays so until its spec changes.
- A changed spec is a new request. The old acceptance is revoked, and its findings that still match are accepted by the new one, at once or when it is approved. An edit that is refused changes nothing. Deleting the resource puts its findings back.
- When more than `maxFindings` match at the start, nothing is accepted, because the condition says more than was meant. Later, it takes no more than that many.

| `Ready` | Reason | What it means |
|---|---|---|
| `Unknown` | `Pending` | the server has not looked at the spec yet |
| `Unknown` | `AwaitingApproval` | a maintainer has to decide |
| `True` | `Approved` | the message says how many findings it holds and until when |
| `False` | `NotAccepted` | too many findings, an owner who is not a member, or a date the tenant does not allow; tried again every 15 minutes |
| `False` | `Rejected`, `Revoked`, `Expired` | it accepts nothing any more; the message says who decided |
| `False` | `InvalidSpec`, `TenantNotFound` | the resource is refused |

`kubectl get rex` lists them. The Policies page shows the same, and the search `acceptance:<id>` lists the findings.

To decide that findings are not affected or out of scope, use an `AutomationPolicy`. Such a decision has no end date.

### ComplianceFramework and ClusterComplianceFramework

A framework Rampart does not ship, described as data: a tenant's own (`ComplianceFramework`, namespaced) or one the platform offers every tenant (`ClusterComplianceFramework`). Each control is matched to findings by CWE, category or scanner rule, optionally from a minimum severity, or attested by a person. The fields, the rules and an example are in docs/27; the decision in docs/16 D102.

## 4. Integrations

### `Connector`

![Connector lifecycle](images/connector-lifecycle.svg)

Created only as a resource (D82); the operator validates it with the allowlist scoped to its tenant and type (D77) and is the only reader of its Secret (D1); callbacks arrive on `/hooks/tracker/{id}` (D78, D287).

```yaml
kind: Connector
metadata: {name: jira-sec}
spec:
  type: jira                               # jira | github | slack | teams | email | webhook | dependencyTrack
  direction: outbound                      # outbound | inbound | bidirectional
  jira:
    url: https://example.atlassian.net
    credentialsSecretRef: {name: jira-sec-creds}     # keys: email, apiToken (or pat)
    defaultProject: SEC
    issueType: Bug
    severityToPriority: {critical: Highest, high: High, medium: Medium, low: Low}
    statusMapping:
      closedStatuses: [Done, Won't Do]
      resolutionToState: {"Won't Do": risk_accepted, "False Positive": not_affected}
    twoWaySync: true
    syncInterval: 5m
    customFields: {customfield_10042: "{{ finding.risk_score }}"}
status:
  conditions: [{type: Connected, status: "True", reason: AuthOK}]
  webhookURL: https://rampart.example.com/hooks/tracker/0193...
  lastSync: ...
```

Examples for Notifiers and Webhooks:
```yaml
# Slack Notifier (chat.postMessage with Block Kit)
kind: Connector
metadata: {name: slack-sec-alerts}
spec:
  type: slack
  direction: outbound
  slack:
    tokenSecretRef: {name: slack-bot-token, key: token} # Bot token (xoxb-...)
    defaultChannel: "#security-alerts"
  routing:                                             # optional; a part that is left out lets everything through (D249)
    minSeverity: high                                  # critical | high | medium | low | info
    applications: [Payments API]                       # names; a message about no single application is then not sent
    events: [finding_created, sla_breached]            # finding_created takes the digest of a large run too
    # The events: finding_created, digest, close_held, sla_due_soon, sla_breached, acceptance_requested, acceptance_expiring,
    # acceptance_expired, attestation_expiring, campaign, automation_policy, feed_sync, feed_sync_failed,
    # task_failing, task_recovered, source_silent

---
# Microsoft Teams Notifier (Power Automate Workflows webhook with Adaptive Cards)
kind: Connector
metadata: {name: teams-sec-alerts}
spec:
  type: teams
  direction: outbound
  teams:
    webhookSecretRef: {name: teams-workflow-url, key: url}

---
# Signed Outbound Webhook (CloudEvents v1.0 or raw format with HMAC-SHA256 signature)
kind: Connector
metadata: {name: audit-webhook}
spec:
  type: webhook
  direction: outbound
  webhook:
    url: https://siem.example.com/webhook
    secretRef: {name: webhook-hmac-key, key: secret} # signs each delivery: webhook-id, webhook-timestamp, webhook-signature (Standard Webhooks, D100)
    format: cloudevents                              # cloudevents | raw
    headers:
      X-Environment: "production"
```

### `ExternalAnalyzer` / `ClusterExternalAnalyzer`
A service that looks for vulnerabilities in the packages of an SBOM, for example `sonatype-analyzer` or `trivy-analyzer`. Rampart sends it packages over gRPC and keeps what it answers. Full account: [38-analyzers.md](38-analyzers.md) (D143, D256).
```yaml
apiVersion: rampart.aspm.dev/v1alpha1
kind: ClusterExternalAnalyzer
metadata: {name: trivy}
spec:
  service: {name: trivy-analyzer, namespace: rampart-system, port: 50051}   # or endpoint, for one that is not a Service
  timeoutSeconds: 60
  tls: {caSecretRef: {name: analyzer-ca}}
  auth: {secretRef: {name: analyzer-token}}
```

### `SBOMAnalyzer` / `ClusterSBOMAnalyzer`
The matcher inside the server: it compares packages with the advisories that the feeds loaded, and calls nobody. `engine` is `hybrid` by default; `rules` has `minConfidence`, `includePreRelease` and `matchDirectOnly`; `sources` says which advisories count. The chart installs one for every tenant (D144, D257).

### `SBOMParser` / `ClusterSBOMParser`
A reader of one SBOM or VEX format (`cyclonedx`, `spdx`, `syft`, `openvex`), as a WebAssembly module like a `ClusterParser`. `options.extractVulnerabilities` turns the vulnerabilities that a document states into findings, and `options.extractVEX` its statements; both are off unless the resource switches them on, and the chart does so for the second one where the format has statements. Full account: [47-crd-driven-sbom-and-openvex-parsers-architecture.md](47-crd-driven-sbom-and-openvex-parsers-architecture.md).

### `PackageRegistry` / `ClusterPackageRegistry`
Where the newest version of a package, and the date of the installed one, are asked (D175, D222). A tenant that declares none is asked about nothing.
```yaml
apiVersion: rampart.aspm.dev/v1alpha1
kind: PackageRegistry
metadata: {name: npm-internal, namespace: acme-shop}
spec:
  ecosystem: npm                       # npm | pypi | maven | golang | cargo | nuget | rubygems | github | wolfi | chainguard
  url: https://npm.acme.example        # omitted: the public registry of the ecosystem
  internal: true                       # these packages are asked here only: their names never reach a public registry
  packages: ["@acme/*"]
  resolutionOrder: 0                   # lower is asked first; the first that has the package answers
  cacheValidity: 24h
  rateLimitPerMinute: 60
  credentialsSecretRef: {name: npm-reader}
```

### `LicenseGroup` / `ClusterLicenseGroup`
A named set of SPDX licence ids, with `basis` for where the grouping comes from. A component is in the group when every way to comply with its expression involves a licence of the group: for `A OR B` both have to be in it, for `A AND B` one is enough (D158). Example: [examples/license-groups.yaml](examples/license-groups.yaml).

### `ExternalTracker` / `ClusterExternalTracker`, and `TicketTracker`
The first two name a container that talks to one ticket platform, over gRPC or HTTP; a tenant's own has to be a `service`, never an `endpoint`. `TicketTracker` binds a tenant to one: its credentials, the project, which findings get a ticket (`ticketing.onCritical`, `minBand`, `maxPerHour`) and whether the platform's changes come back (`twoWaySync`). `mappings` names the account of a person, the project of a team and the priority of a severity on the platform; what it names is locked on the screen of the tracker (D282). Full account: [49-containerized-ticketing-architecture.md](49-containerized-ticketing-architecture.md) (D152).

### Dependency-Track
Removed (D129, D156). Its work is done by the analyzers above.

### `IdentityProvider` / `ClusterIdentityProvider`
OIDC or SAML configuration per tenant or platform-wide. Full reference: [14-sso-and-identity.md](14-sso-and-identity.md) §7.

### `ClusterFeed` (kind `ClusterFeedMirror` is still accepted)
Which sources of vulnerability data the server reads, and from where. The full account is [docs/33](33-vulnerability-feeds-and-kev-architecture.md) section 0; the keys are the ones the parser accepts (it refuses any other).
```yaml
apiVersion: rampart.aspm.dev/v1alpha1
kind: ClusterFeed
metadata: {name: default}
spec:
  egress: deny                      # allow (default) | deny: with deny only a feed that has a url (a mirror) is read
  storageMode: lightweight          # lightweight (default) | full: what is kept, see docs/33 section 4
  kev:  {url: https://mirror.internal/kev/known_exploited_vulnerabilities.json}   # a full file
  epss: {url: https://mirror.internal/epss/epss_scores-current.csv.gz}            # a full file
  nvd:  {url: https://mirror.internal/nvd/rest/json/cves/2.0, tokenFile: /etc/rampart/feed-secrets/nvd}   # an API address
  osv:  {url: https://mirror.internal/osv, ecosystems: [Go, PyPI, npm]}           # a base address; the ecosystems it reads
  vulnrichment: {}                  # optional sources: named means on; enabled: false switches one off
  euvd: {tokenFile: /etc/rampart/feed-secrets/euvd}
  spdxLicenses: {}                  # which licences the OSI approved and the FSF calls free
  custom:
    - {name: inhouse, format: intel-jsonl, url: https://feeds.internal/x.jsonl}
  sourcePrecedence: [nvd]           # optional: who is believed about a description, a score or a CWE, first to last
# kev and epss run without any block, and osv for the ecosystems the server is given; nvd needs enabled: true or a
# tokenFile. Any source takes enabled: false.
# A token file must be under /etc/rampart/feed-secrets (a push token under /var/run/rampart/feeds).
```
The Feeds page (`/feeds`) shows what each feed did and why a feed that is not run is not (`disabled_reason`: `switched_off`, `egress_denied`, `no_ecosystem`, `server_disabled`).

`sourcePrecedence` takes `nvd`, `vulnrichment`, `ghsa` (GitHub's advisories, read through OSV), `osv`, `kev` and the name of a custom `osv-zip` feed. A source left out follows in the default order: a description from `ghsa`, `osv`, `nvd`, `kev`; a score from `nvd`, `vulnrichment`, `ghsa`, `osv`; a CWE from `nvd`, `vulnrichment`. A changed order applies to a vulnerability when a source next writes it (D203).

### `ScheduledScan` (optional module)
Launches a Kubernetes Job from a template (e.g. Trivy image scan) and feeds the result as a `ReportIngest`.
```yaml
spec:
  schedule: "0 1 * * *"
  source: nightly-trivy
  jobTemplate: {spec: {template: {spec: {containers: [{name: trivy, image: aquasec/trivy, args: [image, --format, sarif, -o, /out/report.sarif, ghcr.io/example/payments-api:latest]}]}}}}
  outputPath: /out/report.sarif
```

## 5. Tenancy and access

### `Tenant` (cluster-scoped)
```yaml
kind: Tenant
metadata: {name: team-payments}
spec:
  displayName: Payments
  namespaces: [team-payments]        # namespaces this tenant owns; created if missing. The binding comes only from this list
  internalPackages: ["pkg:npm/@acme/*"]        # never sent to an external analyzer (D160)
  quotas: {maxIngestsPerHour: 500, maxReportBytes: 104857600}
  deletionPolicy: Retain             # or Purge (D21)
status: {tenantId: 0193..., observedGeneration: 1, conditions: [...]}
```

`quotas` lower the platform's limits for this tenant and cannot raise them (D233). `maxIngestsPerHour` counts every report the tenant hands over in a clock hour, over HTTP or as a `ReportIngest`. `maxReportBytes` is a whole number of bytes. One that is left out means the platform's limit. Administration shows what is in force and how much of the hour is used.

### `AccessBinding`
```yaml
kind: AccessBinding
metadata: {name: payments-triage, namespace: team-payments}   # the tenant that owns the namespace
spec:
  role: triager                      # viewer | triager | maintainer | owner | admin (scope.tenant only) | custom:<name>
  subjects:                          # 1 to 500
    - kind: Group                    # a name in the groups claim, compared exactly
      idp: okta                      # optional: only when this provider signed the person in
      name: payments-devs
    - kind: User                     # name: an address, or subject: the provider's own id
      idp: okta
      subject: 00u1abcd
    - kind: ServiceAccount           # the subject of an API token; no idp
      name: ci-payments
  scope:                             # at least one
    applications: [payments-api]     # slugs
    hierarchy: [fintech.payments]    # this node and everything under it
    # tenant: true
```

### `CustomRole`
```yaml
kind: CustomRole
metadata: {name: auditor, namespace: team-payments}           # bound as custom:auditor, in this tenant
spec:
  displayName: Auditor
  description: Reads everything and the audit log, and changes nothing.
  extends: viewer                    # viewer (the default) | triager | maintainer | owner
  permissions: [audit.read, reports.download]                 # what is added
```

A role of the tenant's own: a built-in role and what is added to it (D234). The permissions are listed in [07-enterprise.md](07-enterprise.md) §2 and on the Administration page. An edit holds from the next request of everyone who has the role. A binding of a role that is not there gives nothing and says so (`Ready=False`, `RoleNotFound`), and so do both when two namespaces of a tenant have a role of the same name. What people may do follows at once; the status of the binding follows within five minutes.

### `ClusterAccessBinding`
```yaml
kind: ClusterAccessBinding
spec:
  role: viewer
  subjects:
    - {kind: Group, idp: corp, name: security-team}
  scope:
    tenants: [payments, retail]      # slugs, or allTenants: true
```

A `ClusterAccessBinding` gives built-in roles only: a `CustomRole` belongs to one tenant.

What a resource grants is worked out at each request, so an edit or a deletion takes effect at the next one. The Access screen shows it with the name of the resource and does not remove it (D213).

### `ScheduledReport`
```yaml
kind: ScheduledReport
metadata: {name: monthly, namespace: team-payments}
spec:
  title: Monthly security report     # the default is "Security report"
  schedule: "0 7 1 * *"              # five fields, in UTC, or @weekly, @monthly...; at most once a day
  days: 30                           # how far it looks back: 7 to 180
  applications: [Payments API]       # by name; leave it out for all of them
  connectors: [ciso-mail]            # an email connector sends the file, the others a link to it
  # suspend: true
```

A PDF about what is open, what changed and what is late, how each score was worked out, and which tools looked at each application and when (D241, D284). What is in it is in [60](60-security-report.md). What is wrong with a spec is said in `Ready`. An application or a connector that is not there is said on the Reports page, because it may come or go after the resource was applied.

## 6. Status and summaries: what may be written back

Allowed in `status`: conditions, ids, timestamps, counters by severity/band (fixed cardinality), last error string (truncated), URLs. **Not allowed**: lists of findings, per-finding anything, unbounded arrays. The operator writes status via server-side apply with field manager `rampart-operator`.

## 7. Versioning plan

Each kind is promoted by itself, when its definition has stood still (D245).

| Version | Kinds | What it promises |
|---|---|---|
| `v1alpha1` | all | May change in any release, with a line in the release notes |
| `v1beta1` | `Tenant`, `Application`, `RiskPolicy`, `ClusterRiskPolicy`, `SLAPolicy`, `ClusterSLAPolicy`, `ComplianceFramework`, `ClusterComplianceFramework`, `Parser`, `IntegrationPackage` | A manifest that is accepted stays accepted: fields and values are added, and none is taken away or tightened. CI compares each change with `main` (`hack/crds-compat.py`) |
| `v1` | none yet | After a kind has been `v1beta1` for two minor releases |

- **A kind becomes `v1beta1`** when nothing in it was taken away or tightened over the last two minor releases: `python3 hack/crds-compat.py <tag> --all`.
- **Both versions have the same schema**, so the API server changes `apiVersion` and nothing else (conversion strategy `None`). There is no conversion webhook. The first change that needs one brings it, as a new version.
- **Manifests in `v1alpha1` go on working.** `kubectl get` shows `v1beta1` where there is one; `kubectl get applications.v1alpha1.rampart.aspm.dev` asks for the older.
- **Objects are stored as `v1alpha1`**, and the operator reads that version, so that new definitions work with the release before, and a new release with old definitions. Storage moves with `v1`, and the older version is announced as deprecated one release before.
- `v1beta1` needs the definitions of this release. Helm does not update them: apply [deploy/rampart-crds.yaml](../deploy/rampart-crds.yaml) at each upgrade.

## 8. Operator behaviour summary

| CRD | Reconcile does | Status writes | Finalizer |
|---|---|---|---|
| Tenant | ensure namespace + labels, upsert tenant row, apply quotas | counts, tenantId | yes: refused while it has data unless `deletionPolicy: Purge` (D49) |
| Application | upsert rows, evaluate selectors against known assets, link workloads from connected clusters | counts, risk | yes: the row is kept and orphaned (D49) |
| HierarchyNode | create the node under its parent, or take over the one an application made (D244) | path, applications, risk | yes: the node is kept, with what is under it (D49) |
| ScanSource | upsert row, mint ingest token Secret, schedule pulls (apiPull) | last ingest, counters, Connected | yes: disabled, tokens revoked, secret material removed (D49) |
| ClusterScanSource | upsert the config row; the `collector` target reads the cluster | Ready: `Reading`, `PartlyRead`, or why nothing is read | no: the row is removed and the findings stay (D236) |
| ReportIngest | enqueue parse job once per uid, mirror job state, GC on TTL | phase, stats | no |
| DedupPolicy / ClusterDedupPolicy | upsert policy row; a sweep brings the findings in line within a minute | Ready, or why it is refused | no: the row is removed and what it set aside comes back (D237) |
| RiskPolicy / SLAPolicy | upsert policy row; enqueue recompute job when changed | evaluation counters | yes: removed, and due dates and scores recomputed (D49) |
| RetentionPolicy / ClusterRetentionPolicy | upsert policy row; the next retention sweep reads it (D244) | Ready, or that another is in force | yes: the row is removed, and the periods of the level above hold |
| Exception | upsert policy row; the server makes, changes or revokes its risk acceptance (D231) | how many findings it holds, or why it accepts nothing | no: the server revokes the acceptance within half a minute after the row is gone |
| Policy | compile CEL (report compile errors as `Ready=False`), upsert | match counters | no |
| Connector | validate credentials (test call), register webhooks, upsert | Connected, webhook URL | yes (deregister webhook) |
| ClusterFeedMirror | upsert feed config, schedule sync jobs | per-feed last sync | no |
| AccessBinding / ClusterAccessBinding | store the resource; the roles are worked out from it at each request (D213) | `Ready` | no: a deletion ends the roles at the next request |
| CustomRole | store the resource; the bindings that name it are worked out at each request (D234) | `Ready` | no: a deletion ends what it gave at the next request |
| ScheduledReport | store the resource; the server makes the report when it is due (D241) | `Ready` | no: the schedule ends, and the reports that were sent stay |
| ScheduledScan | create CronJob with sidecar uploader | lastScheduleTime | yes |
