# 25. Integration contracts: adding a tool without a Rampart release

This document is for someone who wants Rampart to talk to a tool it does not know yet. It covers the ways that work today, with no change to Rampart's code:

1. **A notifier described as data.** You write an `IntegrationPackage`: the request to send, the secrets it needs, and the hosts it may reach.
   **A tracker described as data** works the same way, with one request per ticket operation (§5).
2. **A report format described as data.** You write an `IntegrationPackage` that says how to recognise the report and how each record maps to a finding.
3. **A vulnerability database as a feed plugin.** You run a container that fetches the database and posts it to Rampart in one documented format.

For a scanner whose output you can reshape yourself, there is a fourth way with no package at all: write the Generic JSON format (§4).

The design behind them is in docs/19 (tiers), docs/23 §6 (the plugin design) and docs/16 D89, D94, D98 and D189 (the decisions and their reasons).

## 1. Notifier package

### What you write

```yaml
apiVersion: rampart.aspm.dev/v1alpha1
kind: IntegrationPackage
metadata: {name: google-chat, namespace: team-payments}
spec:
  kind: notifier
  runtime: declarative
  version: 1.0.0
  description: Posts to a Google Chat space
  secrets: [{name: webhookUrl}]
  egress: [chat.googleapis.com]
  send:
    request:
      method: POST
      url: "{{ secrets.webhookUrl }}"
      json:
        text: "*{{ message.title }}*\n{{ message.summary }}\n<{{ message.url }}|Open in Rampart>"
    expect: "status == 200"
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: Connector
metadata: {name: chat-sec, namespace: team-payments}
spec:
  type: plugin
  plugin:
    name: google-chat
    secrets:
      webhookUrl: {name: chat-sec-hook, key: url}
  routing: {minSeverity: high}
---
apiVersion: v1
kind: Secret
metadata: {name: chat-sec-hook, namespace: team-payments}
stringData:
  url: https://chat.googleapis.com/v1/spaces/.../messages?key=...
```

Apply them with `kubectl apply` or `rampart apply -f`. The package shows under **Integrations → Installed packages**, and the connector shows in the connector list as "Package google-chat".

### Fields

| Field | Meaning |
|---|---|
| `kind` | `notifier`. A parser is §2, a tracker §5. `source` is refused by name: its declarative engine is not built yet. |
| `runtime` | `declarative`. `wasm` and `grpc` are code; they are tier 2 and are refused in a tenant namespace. |
| `version` | A semantic version, such as `1.0.0`. |
| `secrets` | The secrets the package needs, by name. The connector must supply every one, and no other. Each is stored as `connector:<connector>:<name>`. |
| `configSchema` | Optional. An object with typed properties (`string`, `integer`, `number`, `boolean`, optional `enum`) and `required`. The connector's `plugin.config` is checked against it. |
| `egress` | The hosts the package may reach: a name, or `*.domain`. IP addresses are refused. |
| `send.request` | `method` (POST, PUT or PATCH), `url`, optional `headers`, and either `json` or `body`. |
| `send.expect` | A CEL condition on `status`. The default is any 2xx status. |

### Templates

A template is `{{ root.field }}`, with no filters, logic or loops. It can read three roots:

| Root | Fields |
|---|---|
| `message` | `title`, `summary`, `severity`, `url`, `appName`, `findingId`, `timestamp`, `id` |
| `config` | the properties of `configSchema` |
| `secrets` | the names in `secrets` |

A placeholder that names a field that does not exist is refused when the package is applied, not when the first message is sent. Message text cannot go into a header.

### What Rampart guarantees

- **Escaping.** Inside `json`, every rendered value is a JSON string, so a finding title cannot break the document.
- **Network.** The rendered URL must be https, and its host must be in `egress`. The request then goes through the SSRF-safe client: private and loopback addresses are refused unless a platform administrator allowed them, and cross-host redirects are refused.
- **Tenant isolation.** A package is installed in one tenant. It reads only its own connector's secrets.
- **Failure.** A package that does not validate is kept with its error, and shown as "Not used: …". A connector that names it is `Ready=False` with reason `PackageInvalid`. A connector that names no installed package gets `UnknownIntegration`.
- **Connection status.** A declarative notifier has no check request, so its connector reads "Not checked yet" until its first delivery.

## 2. Parser package

### What you write

```yaml
apiVersion: rampart.aspm.dev/v1alpha1
kind: IntegrationPackage
metadata: {name: pip-audit, namespace: team-payments}
spec:
  kind: parser
  runtime: mapping
  version: 1.0.0
  description: pip-audit JSON
  family: pip-audit          # the scanner the findings come from
  category: sca              # sast, sca, secret, iac, dast, cspm, compliance
  detect:
    filenames: ["pip-audit*.json"]
    probes:
      - jsonHasKeys: [dependencies, fix_versions]
  input:
    format: json             # json or jsonl
    records: $.dependencies[*].vulns[*]
    parent: dep              # the name the enclosing object gets in expressions
  map:
    ruleId: rec.id
    title: 'rec.id + " in " + dep.name'
    description: rec.description
    severity: rec.severity
    vulnIds: '[rec.id]'
    location:
      package:
        purl: '"pkg:pypi/" + dep.name.lowerAscii() + "@" + dep.version'
        name: dep.name
        installedVersion: dep.version
        fixedVersion: 'size(rec.fix_versions) > 0 ? rec.fix_versions[0] : ""'
  severityMap: {CRITICAL: critical, HIGH: high, MODERATE: medium, LOW: low}
```

Apply it with `kubectl apply` or `rampart apply -f`. Then upload as usual: `rampart upload --parser pip-audit report.json`. The CLI always needs the name (or `--detect`, which lets the server choose from the file using the `detect` rules); see D130.

### Fields

| Field | Meaning |
|---|---|
| `family`, `category` | The scanner and the kind of finding. Required. |
| `detect` | `probes` (keys that must all appear in the first 64 KiB) and `filenames` (a glob on the file name; only a direct upload has one, a presigned upload is detected by its content). At least one is required; give probes. |
| `input.records` | A path to the records: `$.a[*].b[*]`. The file is streamed one record at a time. |
| `input.parent` | The name of the enclosing object in expressions (`dep` above). |
| `map.*` | A CEL expression per field. `ruleId` and `title` are required. Expressions read `rec` (the record), the parent, `doc` (the top-level fields read before the records) and `ctx` (branch, commit, pipeline URL). |
| `severityMap` | The tool's severities to Rampart's. An unmapped value is read as is. |
| `limits` | `maxRecords` (500 000) and `maxDepth` (64). |

### What Rampart guarantees

- **Checked when applied.** A misspelled field is refused, not ignored; every expression is compiled. A package that does not validate is kept with its error and not used.
- **Tenant isolation.** A package parses only its own tenant's uploads.
- **Built-ins first.** A built-in parser owns its name and wins a tie in detection, so a package cannot take over `trivy` or `sarif`.
- **Bounded.** Each expression has a CEL cost limit; records and nesting are capped. A record that fails is listed on the run page as unreadable (D51), and the rest of the report is read.

## 3. Feed plugin (vulnerability databases)

Findings always come from scanners and Dependency-Track (D39). A feed only adds intelligence to them: exploited or not, and how mature the exploit is. A feed plugin is a container you own. It fetches one database, often a licensed one (VulnDB, a vendor's exploit intelligence, an in-house list), and hands Rampart a file. **It never writes Rampart's database**: the feed syncer is the only writer of the global tables (D19).

### Format: intel-jsonl

One JSON object per line:

```json
{"id":"CVE-2024-3094","exploited":true,"maturity":"weaponized","reportedAt":"2024-03-29","evidence":"vendor advisory"}
```

| Key | Meaning |
|---|---|
| `id` | A CVE id. |
| `exploited` | Exploitation seen in the wild. |
| `maturity` | `none`, `poc` or `weaponized`. |
| `reportedAt` | When the source reported it (optional). |
| `evidence` | Free text shown with the score's reason (optional). |

**One bad line refuses the whole file.** A half-read feed would silently drop records.

A record changes the score through the built-in factors `EXPLOITED_REPORTED` (+300, only when the CVE is not already in KEV) and `EXPLOIT_WEAPONIZED` (+120). In a `RiskPolicy` the same data is available as `vuln.exploited`, `vuln.exploited_sources` and `vuln.exploit_maturity` (D88).

### Two ways to deliver

**Pull.** Serve the file at a URL inside the cluster:

```yaml
kind: ClusterFeedMirror
metadata: {name: default}
spec:
  custom:
    - {name: vulndb, url: http://vulndb-proxy.feeds.svc/intel.jsonl, format: intel-jsonl}
```

A pulled feed can also be an OSV zip (`format: osv-zip`).

**Push.** Post the file, up to 64 MiB:

```yaml
kind: ClusterFeedMirror
metadata: {name: default}
spec:
  custom:
    - {name: vulndb, format: intel-jsonl, pushTokenFile: /var/run/rampart/feeds/vulndb/token}
```

```
POST /api/v1/feeds/vulndb
Authorization: Bearer <the token>
Content-Type: application/x-ndjson

<the intel-jsonl file>
```

| Answer | Meaning |
|---|---|
| `202` | Staged. It is loaded on the next feed sync (`feeds.interval`, 6 h by default). The body gives the record count and SHA-256. |
| `401` | Unknown feed, or wrong token. Both give the same answer, so a caller cannot tell which feeds exist. |
| `413` | Over 64 MiB. Serve a larger feed at a URL instead. |
| `422` | A line did not validate. Nothing was kept, and the error names the line. |

A push feed's token reaches that feed and nothing else. It is not a user and has no role.

### Running it with the Helm chart

```yaml
feeds:
  plugins:
    - name: vulndb
      image: registry.example.com/vulndb-to-intel:1.0.0
      schedule: "0 */6 * * *"
      tokenSecret: rampart-feed-vulndb        # a Secret with key "token"
      env:
        - {name: VULNDB_API_KEY, valueFrom: {secretKeyRef: {name: vulndb-licence, key: apiKey}}}
```

For each plugin, the chart:
- creates a CronJob, with no database credentials and no service account token;
- gives the container `RAMPART_FEED_PUSH_URL` and `RAMPART_FEED_TOKEN`;
- mounts the same Secret into Rampart at `/var/run/rampart/feeds/<name>/token`;
- with network policies on, lets the plugin's pods reach the API port.

The plugin's own egress to its source is yours to restrict.

A minimal plugin is a shell step:

```sh
fetch-my-feed | to-intel-jsonl > /tmp/intel.jsonl
curl -fsS -X POST -H "Authorization: Bearer $RAMPART_FEED_TOKEN" \
  -H 'Content-Type: application/x-ndjson' --data-binary @/tmp/intel.jsonl "$RAMPART_FEED_PUSH_URL"
```

## 4. Generic JSON

A tool with no parser can write this format and upload it with `--format generic`:

```json
{"format": "rampart-generic/v1", "tool": "my-scanner", "version": "2.1",
 "findings": [{"title": "Hard-coded password", "severity": "high", "category": "secret",
               "file": "app/config.py", "line": 12, "cwe": 798, "rule_id": "MS-001"}]}
```

Only `title` is required. It is a superset of DefectDojo's Generic Findings Import, so those files load unchanged. Every field, and how a missing category is inferred, is in the package comment of `internal/parsers/genericjson`.

## 5. Tracker package

A tracker opens a ticket for a finding, and can find it again, comment on it, close it and check its credentials. Each operation is one request, written like a notifier's `send`. The package below is docs/19 §6's Redmine example in this form; `internal/integrations/declarative/tracker_test.go` runs it.

### What you write

```yaml
apiVersion: rampart.aspm.dev/v1alpha1
kind: IntegrationPackage
metadata: {name: redmine, namespace: team-payments}
spec:
  kind: tracker
  runtime: declarative
  version: 1.0.0
  configSchema:
    type: object
    required: [url, projectId]
    properties: {url: {type: string}, projectId: {type: integer}, closedStatusId: {type: integer}}
  secrets: [{name: apiKey}]
  egress: [redmine.acme.example]
  tracker:
    create:
      request:
        method: POST
        url: "{{ config.url }}/issues.json"
        headers: {X-Redmine-API-Key: "{{ secrets.apiKey }}"}
        json: {issue: {project_id: "{{ config.projectId }}", subject: "{{ issue.title }}", description: "{{ issue.body }}\n\n{{ issue.url }}\n{{ issue.label }}"}}
      expect: "status == 201"
      result:
        key: "string(body.issue.id)"
        url: "config.url + '/issues/' + string(body.issue.id)"
    find:
      request:
        method: GET
        url: "{{ config.url }}/issues.json?subject=~{{ issue.label }}"
        headers: {X-Redmine-API-Key: "{{ secrets.apiKey }}"}
      result:
        key: "size(body.issues) > 0 ? string(body.issues[0].id) : ''"
    comment:
      request:
        method: PUT
        url: "{{ config.url }}/issues/{{ ref.key }}.json"
        headers: {X-Redmine-API-Key: "{{ secrets.apiKey }}"}
        json: {issue: {notes: "{{ comment.text }}"}}
    close:
      request:
        method: PUT
        url: "{{ config.url }}/issues/{{ ref.key }}.json"
        headers: {X-Redmine-API-Key: "{{ secrets.apiKey }}"}
        json: {issue: {status_id: "{{ config.closedStatusId }}"}}
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: Connector
metadata: {name: redmine-sec, namespace: team-payments}
spec:
  type: plugin
  plugin:
    name: redmine
    config: {url: "https://redmine.acme.example", projectId: 7, closedStatusId: 5}
    secrets:
      apiKey: {name: redmine-sec, key: apiKey}
  ticketing: {onCritical: true, project: SEC}
---
apiVersion: v1
kind: Secret
metadata: {name: redmine-sec, namespace: team-payments}
stringData:
  apiKey: <your Redmine API key>
```

The connector appears on the **Ticketing** page. As for every tracker, the one connector with `ticketing.onCritical` gets the tickets, and the outbox does the retries, the hourly cap and the record of which finding has which ticket.

### Fields

`kind`, `runtime`, `version`, `secrets`, `configSchema` and `egress` are as in §1. Instead of `send`, a tracker has `tracker`:

| Operation | Required | Reads | Result |
|---|---|---|---|
| `create` | yes | `issue.*` | `key` (required) and `url` |
| `find` | no | `issue.label` | `key` and `url`; an empty key means no ticket carries the label |
| `comment` | no | `ref.key`, `comment.text` | none |
| `close` | no | `ref.key` | none |
| `reopen` | no | `ref.key` | none |
| `check` | no | nothing beyond config and secrets | none |

Each operation has `request` (`method`: GET, POST, PUT, PATCH or DELETE; `url`; `headers`; `json` or `body`, never on GET or DELETE), and an optional `expect` (CEL on `status`, default 2xx). `result.key` and `result.url` are CEL expressions over `status`, `body` (the answer, decoded when it is JSON, else its text) and `config`, and must give strings.

`issue` has `id`, `kind`, `title`, `body`, `severity`, `riskBand`, `riskScore`, `ruleId`, `scanner`, `vulnerabilityId`, `location`, `purl`, `appName`, `project` (from the connector's ticketing policy), `url` (the finding in Rampart) and `label` (Rampart's label for the finding, which `find` searches for).

### What Rampart guarantees

Everything in §1, and:
- **Values in a URL are encoded.** `issue.*`, `ref.key` and `comment.text` are percent-encoded where they land in a URL, so a ticket key or a label cannot add a path segment, a query, a fragment or a host. `config` and `secrets` are written as given: they hold the base URL.
- **Text from findings stays out of headers.** `issue.*` and `comment.text` are refused in a header.
- **An unexpected answer is an error.** A status that fails `expect` is a tracker error: whether it is tried again, and whether the other tickets wait too, is in [58](58-plan-ticketing.md) section 4. A result that is not a string, an empty key on `create`, or an answer over 4 MiB is an error, never a ticket. A `url` that is not an http or https address is dropped.
- **An operation you leave out says so.** Without `comment`, `close`, `reopen` or `check`, those calls fail with "the tracker does not declare this operation", and a ticket that could not be closed stays open in Rampart. Without `reopen`, a finding that comes back gets a new ticket that names the old one (D281). Without `find`, Rampart relies on its own record of the finding's ticket.
- **Connection status.** A declarative tracker is not probed; its connector reads "Not checked yet" until its first ticket.

## 6. Not built yet

| Not built | Instead |
|---|---|
| Declarative sources (D98) | The Dependency-Track source; a parser package or Generic JSON for a tool whose reports you can upload |
| Status sync for a declarative tracker (polling or webhooks) | A gRPC tracker container (`ExternalTracker`, D152) for two-way sync |
| Code plugins for parsers (WebAssembly) and notifiers, and `ClusterIntegrationPackage` with signature verification | gRPC trackers and analyzers are built (D152, D143); the rest is tier 2, a later phase (docs/19 §7, docs/23 §6.6) |
| Packages pulled from an OCI registry | Packages are applied as resources |
| A push feed in OSV format | Pull it from a URL |
