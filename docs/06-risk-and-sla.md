# 06 — Risk scoring, SLA, policy engine

![Explainable risk score](images/risk-score.svg)

## 1. Goals

- **Explainable**: every score lists its factors and points; no hidden ML in the core.
- **Configurable**: defaults ship as a `ClusterRiskPolicy`; tenants override with `RiskPolicy`.
- **Reactive**: scores recompute when intel changes (KEV addition, EPSS jump) or asset context changes, without rescanning (ArmorCode/Wiz behaviour).
- **Comparable to the market**: 0–1000 scale (Snyk, Rapid7, DefectDojo Pro posture score) with bands.

## 2. Score formula (default policy)

```
score = clamp( base(severity) + Σ factor_points(finding, vuln, asset, app, env) , 0, 1000 )
```

| Component | Default | Source |
|---|---|---|
| base | critical 600 · high 400 · medium 200 · low 80 · info 10 | normalized severity (CVSS-derived when available) |
| KEV | +300 | CISA KEV feed |
| EPSS ≥ 0.5 / ≥ 0.1 | +150 / +60 | FIRST EPSS |
| exploit maturity functional/weaponized | +120 | feeds (VulnCheck/Exploit-DB when configured), CVSS v4 Threat `E` |
| internet-facing app or env | +100 | Application / Environment |
| sensitive data (pci/pii/phi) | +80 | Application |
| business criticality critical / high | +100 / +50 | Application |
| production environment | +60 | Environment |
| fix available | +20 (nudge: cheap to fix) | finding |
| compensating control relevant to category | −80 | Application |
| reachability = unreachable (from external tools) | −200 | finding.reachability |
| age > 90 days open | +30 | finding.first_seen |
| secret verified live (from scanner) | +250 | finding.evidence.verified |

Bands (lower bounds): critical 800, high 600, medium 300, low 0. The band drives SLA; the raw score drives ordering.

Factors are CEL expressions evaluated with a fixed environment: `finding`, `vuln`, `asset`, `app`, `env`, `now`. Cost-limited (CEL cost budget) and compiled once per policy version.

### 2.1 Dynamic Enterprise Attributes & Edge Cases

Rampart applications support arbitrary dynamic enterprise attributes declared under `spec.attributes` in the `Application` CRD and stored as `attributes JSONB` in PostgreSQL (Migration 55). These are exposed in CEL expressions via `app.attributes`.

When authoring custom risk policy factors or writing CEL rules against dynamic attributes, engineers must adhere to the following operational guardrails and edge-case behaviors:

1. **Case Sensitivity in Attribute Keys (حساسية حالة الأحرف في السمات)**:
   - JSONB keys in PostgreSQL and CEL map lookups are strictly **case-sensitive**.
   - `app.attributes.has_vpn` is NOT equivalent to `app.attributes.has_VPN` or `app.attributes.hasVpn`.
   - **Standard**: All attribute keys declared in CRDs and evaluated in CEL policies MUST strictly follow `snake_case` (e.g., `has_vpn`, `network_tier`, `pci_scope`, `container_hardened`).

2. **Handling Missing Attributes & Fail-Safe Defaults (غياب السمة من التطبيق)**:
   - In CEL, accessing an undeclared key via dot-notation (e.g., `app.attributes.has_vpn`) on a map that does not contain that key can cause evaluation errors if unguarded.
   - Always guard dynamic attribute access using one of two safe patterns:
     - The standard CEL membership check: `has(app.attributes.has_vpn) && app.attributes.has_vpn == true`
     - Or the Rampart helper: `attr(app, 'has_vpn', false)`
   - This ensures that if a new or legacy application does not carry the attribute, scoring evaluates safely to `false` without failing the factor evaluation or halting the ingestion pipeline.

3. **Strict Type Coercion in YAML/JSON (التحويل التلقائي للأنواع)**:
   - CEL enforces strict type validation. A boolean condition `app.attributes.has_vpn == true` will evaluate to `false` (or fail) if the attribute in YAML was quoted as a string: `has_vpn: "true"`.
   - Ensure manifests provide the native JSON/YAML data types:
     - Booleans: `true` / `false` (unquoted)
     - Numbers: `80` (unquoted integer/float)
     - Strings: `"internal"` / `"dmz"`
     - Lists: `["pci", "hipaa"]`

**Roll-ups**: `application.risk_score = max(open finding score)` plus a density term `min(100, 2 × count(open critical/high))`, shown separately as "max risk" and "exposure count" (Brinqa max-based asset score, Dependency-Track inherited risk). Hierarchy nodes aggregate children. **Posture score** (0–1000, higher is better) = 1000 − weighted open risk normalized by asset count, with SLA adherence and coverage as modifiers; defined in the same policy so it is tunable.

## 3. SSVC and other decision tables

A decision table in the `SLAPolicy` says when to act on a finding (D239). A row has a condition, a name and a time. Rampart ships two tables of CISA as YAML; an organisation changes them or writes its own.

| Decision point | Where the answer comes from | While there is none |
|---|---|---|
| Exploitation | the KEV catalogue; `vuln.exploited` and `vuln.exploit_maturity` when those feeds are on | not known to be exploited |
| Automatable, Technical impact | CISA's own answer for the CVE (the Vulnrichment feed) | "no" and "total", as the guidance of BOD 26-04 says |
| Publicly exposed | the application's `internetFacing` | not exposed |
| Mission and well-being | the application's business criticality; this mapping is ours | the criticality is always set |

Automatable and Technical impact are never worked out from a CVSS vector. They are other questions, and a guess would look like CISA's answer.

## 4. SLA

- Policy resolution order: `SLAPolicy` in tenant namespace matching the application (by selector/labels) → namespace default → `ClusterSLAPolicy` → built-in.
- Built-in matrix (days) mirrors the market medians:

| Risk band \ App criticality | critical | high | medium | low |
|---|---|---|---|---|
| critical | 3 | 7 | 14 | 30 |
| high | 7 | 14 | 30 | 60 |
| medium | 30 | 45 | 90 | 120 |
| low | 90 | 120 | 180 | 365 |

- Caps: KEV `dueDate` wins when earlier (FedRAMP VDR and CISA BOD 26-04 behaviour); `maxDays`, for the matrix only.
- A decision of the policy's table comes before the matrix: its days, or no deadline, or the matrix when the row names no time (section 3).
- `sla_start` = `first_seen` (default) or `verified_at`; `restartOnReactivation` resets on reopen; risk acceptance pauses the clock (`sla_paused_at`), expiry resumes.
- Band change (re-score) recomputes `sla_due` from the original `sla_start`, never extends past an already-breached due date.
- A daily (and on-event) sweep marks `sla_breached_at`, emits `finding.sla_breached`, drives notifications `beforeBreach` and `onBreach`, and updates adherence read models (`% within SLA`, `MTTR by band`, `breaches by team`).
- Compliance presets shipped as `ClusterSLAPolicy` examples: `pci-dss` (critical/high 30d), `fedramp-rev5` (30/30/90/180), `fedramp-vdr` (4/14/30 by exploitability × reachability), `cisa-bod-26-04` and `cisa-ssvc` (decision tables, section 3). The old `cisa-bod` (15/30) is gone: CISA revoked the directives it was made from.

## 5. Policy engine (automation)

What is built (D228, D230): `AutomationPolicy` and `ClusterAutomationPolicy` with the triggers `finding.created`, `finding.updated`, `finding.reopened` and `finding.sla_breached`, the actions `setState`, `setSeverity`, `addTags`, `setOwner`, `notify` and `failGate`, both modes, priority and stop. docs/04 has the fields. A webhook is a `notify` to a webhook connector. The rest of this list is the first design. It is not built, and D230 says why.

- Language: CEL (cel-go) with the same environment as risk factors plus `gate`, `run`, `event`. Reasons to choose CEL over Rego first: identical language to Kubernetes CRD validation and Kyverno; sandboxed; cheap; easy to expose in UI with autocomplete. Rego via embedded OPA is an optional engine (P3) for teams with existing policies.
- Triggers: `finding.created`, `finding.updated` (with changed-field list), `ingest.completed`, `gate.evaluated`, `schedule`, `risk_acceptance.expiring`, `sla.breaching`.
- Actions: `setSeverity`, `setState` (+justification), `setVerified`, `setOwner`, `addTags` / `removeTags`, `assignGroup`, `createTicket`, `updateTicket`, `notify`, `failGate`, `callWebhook`, `setField` (custom fields).
- Modes: `enforce` and `simulate` (DefectDojo Pro "simulate" idea): simulate records what *would* happen in `policy_simulation` rows the UI shows before enabling.
- Ordering: policies sorted by `spec.priority` then name; first `stop: true` halts the chain.
- Loops: an action that triggers `finding.updated` carries `actor = policy:<name>`; policies do not re-fire on their own updates (depth 1).
- Every match is auditable: `FindingEvent.actor = policy:<name>` and a `policy_evaluation` counter per policy for status.

## 6. Exceptions and risk acceptance workflow

1. Analyst (role ≥ triager) requests acceptance with decision, justification (OpenVEX enum when `not_affected`), impact statement, expiry (max from tenant settings, e.g. 180 days), optional proof file.
2. If `tenant.settings.riskAcceptanceApproval = true`, a user with role ≥ maintainer on the scope (and not the requester) approves; otherwise auto-approved. A request that waits is announced in the app and through connectors, and the requester is told the answer (D251).
3. On approval: state → `risk_accepted` / `not_affected`, SLA paused, ticket (if any) commented and transitioned per connector mapping.
4. Scheduler: 14 d and 1 d before expiry → notification; on expiry → `onExpiry` (`reactivate` → state `open`, SLA resumed or restarted; `notify_only`).
5. An `Exception` resource asks for the same for every finding that a condition matches, also those of later scans ([04](04-crds.md), D231). Its request is approved by a maintainer of the whole tenant.
6. Everything is in `FindingEvent` and `AuditEvent`; exports include acceptance history for auditors (SOC 2 / ISO 27001 evidence).
