# 09 — Roadmap and way of working

Rewritten after the design review. Assumes a team of **four to five engineers** (two backend, one platform/Kubernetes, one frontend, one shared on parsers and QA). With a smaller team the phases stretch proportionally; the order does not change.

| Milestone | End of | Meaning |
|---|---|---|
| **MVP** | Phase 2 (week 17) | Every P0 feature. A team can ingest, triage, score, enforce deadlines and gate CI |
| **v1.0** | Phase 4 (week 29) | Every P1 feature. Replaces DefectDojo in production; Dependency-Track is no longer needed (its matching is done by Rampart's analyzers, D129, D143) |
| v1.x | Phase 5 | P2 features |

## Status (2026-11-12, extended below)

What is built and tested, against the phases below. Everything marked built has automated tests and runs in CI; the kind end-to-end job is written but has not yet run on GitHub.

| Area | State |
|---|---|
| Phase 0: repository, config (D6), logging, OpenTelemetry, ops port | built |
| Phase 0: schema v1 with four roles, RLS, migrations Job, `migrate wait`, partition maintenance | built |
| Phase 0: River jobs (own schema), `internal/config/apply`, operator on controller-runtime (envtest), secret sync (encrypted), Helm chart, Docker Compose | built |
| Phase 0: CI (lint, parallel test suites, envtest, Helm, web, Compose, kind e2e, signing, SBOM, provenance) | built; e2e and publish not yet run on GitHub |
| Phase 0: web shell, login, empty workbench; OIDC sign-in; first administrator | built and verified in a real browser against Dex and PostgreSQL |
| Phase 0: operator finalizers (D21): Application orphaned, ScanSource disabled with its tokens revoked, SLAPolicy removed, Tenant refused while it has data unless `Purge`; NetworkPolicy and `ServiceMonitor` in the chart (D49) | built; finalizers tested with envtest and on PostgreSQL, the chart in CI. Not built: policies for the data services, `Archive`, the name-conflict condition |
| Phase 1: upload API (direct), SARIF and CycloneDX parsers, normalization, fingerprints, merge and close, tracks, ephemeral runs, query API with the grammar (in memory), roles and API tokens | built; the query API still filters in memory |
| Phase 1: presigned upload with a parse worker, object storage client (D34) | built; tested against PostgreSQL, River and SeaweedFS |
| Phase 1: query API on SQL with signed cursors; feed sync (KEV, EPSS, OSV) with aliases (D35) | built; tested on PostgreSQL |
| Phase 1: ingest throughput goal | **withdrawn** (D35): measured at about 130 s for 100k results, not reached; benchmark removed |
| Phase 1: `correlation_key` and correlation groups; ephemeral runs with baseline comparison; parser fuzz tests (D37) | built; tested on PostgreSQL |
| Phase 2: triage actions: state machine with VEX justifications, severity override with reason, tags, notes, timeline, bulk (D38) | built; API tested on PostgreSQL, UI (Change state dialog, timeline) tested with Vitest and checked in a browser. Not built: severity and tag editing in the UI, risk acceptance |
| Phase 2: risk acceptance with owner, expiry, optional approval, revoke, expiry sweeper; tenant settings (D39) | built; API tested on PostgreSQL, UI (request dialog, Workflow page) tested with Vitest. Not built: notifications, SLA pause, exceptions by selector |
| Phase 2: stored risk score, band and SLA; re-score on feed changes; SLA breach sweep; pause on risk acceptance; restart on reactivation (D40) | built; tested on PostgreSQL. Not built: `RiskPolicy` and `SLAPolicy` objects, `businessDays`, SLA notifications |
| Phase 2: `SLAPolicy` custom resource (operator, CRD, `rampart apply`, recompute on change) (D41) | built; tested with envtest and on PostgreSQL. Not built: `ClusterSLAPolicy`, per-application selection, `RiskPolicy` (needs CEL) |
| Phase 2: Overview and Applications pages with live aggregates, SLA adherence, MTTR, coverage, trend (D43) | built; tested on PostgreSQL and with Vitest, checked in a browser. Not built: snapshot trend table, newly exploited |
| Phase 2: "Reported by" on a finding: every tool that reported it, when it first and last did, whether it still does, and the same issue found by other tools (D44) | built; tested on PostgreSQL and with Vitest, checked in a browser. Not built: a column in the table, a per-run link |
| Phase 2: in-app notifications for deadline breach, due soon, and risk acceptance ending or ended; bell in the top bar (D45) | built; tested on PostgreSQL and with Vitest, checked in a browser. Not built: routing, digests, other channels (Phase 3) |
| Phase 2: append-only audit log of every mutating call, `GET /audit` with filters, paging and CSV/NDJSON export, Administration page (D46) | built; tested on PostgreSQL (including that the roles cannot change a row) and with Vitest, checked in a browser. Not built: before/after values, retention |
| Phase 2: VEX import (OpenVEX, CycloneDX) deciding findings with precedence and dry run; export in both formats, lossless; `rampart vex`; refuses a VEX as a scan report (D47) | built; tested on PostgreSQL, the CLI and the round trip. Not built: CSAF, import UI |
| Phase 2: roles maintainer and owner; per-application access bindings enforced on triage, bulk, VEX and risk acceptance; Access screen (D48) | built; tested on PostgreSQL and with Vitest. The `AccessBinding` and `ClusterAccessBinding` resources, groups and hierarchy scopes were added with D213. Not built: restricting reads |
| Phase 2: Compliance: OWASP Top 10 2021 and CWE Top 25 by weakness, PCI DSS 4.0.1 req. 6, ISO 27001 A.8 and NIST SSDF by kind of scan; status open / clear / not assessed with evidence; CSV export; page (D52) | built; tested on PostgreSQL and with Vitest, checked in a browser. Not built: ASVS, CIS, SLSA, per-application tab, stored history |
| Phase 3: Compliance frameworks as resources (`ComplianceFramework`, `ClusterComplianceFramework`) matched by CWE, category or scanner rule with a minimum severity, or attested by a person; "met" only where every application in scope was scanned; accepted exceptions shown; `Application.complianceScope`; a reason sentence per control; daily readings kept 400 days; parser ids and packages count as evidence (D102, guide docs/27) | built; tested on PostgreSQL, envtest and with Vitest, checked in a browser. Not built: per-application history, CEL conditions, OSCAL, ASVS and CIS as shipped frameworks |
| Phase 2: native parsers: Trivy, Grype, Semgrep, Gitleaks, TruffleHog (D42), with secrets never stored and TruffleHog verification in the score | built; fuzzed and tested on PostgreSQL. Not built: detect-secrets, image name from the report |
| Phase 2: CI gate (`POST /api/v1/gate`, `rampart gate`) with the built-in new-critical rule (D37) | built; tested on PostgreSQL |
| Phase 1: ingest run page in the UI (D37) | built; Vitest with axe, checked in a browser against the dev mock |
| Phase 1: `RekeyJob`: a GHSA-keyed finding moves to its CVE's key after the alias arrives, merging with an existing one; the old key still finds it (D50) | built; tested on PostgreSQL. Not built: alias expiry, other categories |
| Phase 2: retention: stale occurrences, old resolved findings, run results, old finding keys, raw reports (7 days when they name secrets), abandoned uploads, and the event and audit months, with minimums from PCI DSS 10.5.1 and an audit entry per tenant; partitions created ahead by `rampart maintenance` (Helm CronJob) (D53) | built; tested on PostgreSQL, the chart rendered in CI, Vitest. The `RetentionPolicy` resource and periods per tenant: D244. Not built: notification retention, GDPR purge by asset |
| Phase 2: the Application resource reaches the score: criticality, exposure, data classification and compensating controls are stored and read, a change re-scores existing findings, ingest never overwrites them, `rampart apply` and the operator share one mapping (D55) | built; tested on PostgreSQL and in unit tests |
| Phase 2: `Application.selectors` for repositories and images; an asset is attached to its application for real (the link was never stored); assets waiting in Unassigned move with their findings when a selector claims them (D56) | built; tested on PostgreSQL and in unit tests. Not built: workload selectors (need the collector), a condition for overlapping selectors |
| Phase 2: a not_affected or out_of_scope decision follows the issue to the asset's other tracks, for new findings with the same evidence; the gate does not count them as new (D57) | built; tested on PostgreSQL and in unit tests |
| Phase 2: OWASP Top 10 2025 as a sixth framework, from OWASP's category pages, with the A03 correction; the newer version listed first (D58) | built; tested in unit tests and on PostgreSQL |
| Phase 2 bullet 1: owners on findings (single and bulk, members only), `owner:` with `none` and `me`, tags added and removed in bulk; in the UI: selection with `x` and boxes, the bulk bar with "select all matching", Edit (`a`) for owner, severity and tags; the filter refuses unknown fields and unreadable values instead of widening the match (D59) | built; tested on PostgreSQL and with Vitest (axe on both dialogs), checked in Chromium against the dev mock in light and dark |
| Phase 2 bullet 2: proof files on a risk acceptance: allow-listed by extension and content, at most ten of 10 MiB, stored under a server-chosen name, downloaded only as attachments and audited, never removed (D60) | built; tested in unit tests, on PostgreSQL and with Vitest (axe), checked in Chromium against the dev mock |
| CI runs every test written here: Playwright in Chromium (`web-browser` job), the maintenance CronJob in the Helm job, fuzzing of proof names and of the filter grammar (D61) | built; actionlint clean |
| Phase 1: unreadable records with their position on the run page, the close step skipped on them, and the raw report for maintainers with an audit entry (D51) | built; tested on PostgreSQL and with Vitest. Not built: recoverable records in SARIF, CycloneDX, SPDX and Syft; retention |
| Phase 3.0: Spike 6 (CEL mapping benchmark) and connector model architecture (D69) | built; tested and documented |
| Phase 3.1: Connectors CRD, store, safe client (SSRF guard), notifiers, router, Check() verification (D69) | built; tested on PostgreSQL, envtest, and CI |
| Phase 3.2: Trackers (Jira, GitHub), inbound webhooks, ticket outbox, comment/close lifecycle (D70) | built; tested on PostgreSQL, verified against Jira & GitHub specs. Inbound webhooks moved to the gateway (D78), and what people do to a ticket comes back by reading it (D287); SSRF allowlist scoped per tenant and connector type (D77) |
| Phase 3.3: CI OIDC federation (D22, D72), mass-close guard settings (D71), rate limits & quotas (D73) | built; fuzzed, tested on PostgreSQL and envtest |
| Phase 3.4: Dependency-Track upstream source, FPF streaming parser, sync & debounce state machine (D74) | built (D92): `ScanSource.connector`/`schedule`/`dependencyTrack`, `dtrack_sync` River jobs, 30-min schedule, `/hooks/dependency-track/{id}`, asset key by connector and project name, settle without holding a worker, count check, runs and held closes, decisions as requests, `/sources/{id}/unmapped`, `/map`, `/decisions`; tested on PostgreSQL. Not built: policy violations, SBOM pull and forwarding, write-back (Phase 5); a run against a real DT in CI (DT7) |
| Phase 3.5: Integration SDK, CEL mapping engine, parser conformance kit, Wave 2 native parsers (D75) | built: 10 native parsers (the 8 of D75, GitLab security reports and Generic JSON, D98); `IntegrationPackage` for notifiers (D94) and parsers (`runtime: mapping`, per tenant, by name or detection, D98); `Connector.type: plugin`; feed plugins that push (D89, D94); contract docs/25; notifications as River jobs (D97). Removed: the tracker, notifier and source contracts nothing implemented (D96). Moved to Phase 4: declarative trackers and sources (D98); tier 2 (gRPC, WebAssembly) stays Phase 4/5 |
| Phase 3.6: Groups, views, streaming exports, SSE live updates, NVD/CODEOWNERS, Grafana dashboards (D76) | built: groups (scoped by application, one ticket per group and per correlation group, D90), views, exports (CSV defused D84, OCSF 2007 D86), live updates (`/stream`, triggers + per-replica poller, D91), dashboards built; application charts (trend by band, velocity, age, time to fix, deadlines, list mix bar; D93); NVD synced and `ClusterFeedMirror` built (D86); optional sources (Vulnrichment/SSVC, ExploitDB, Metasploit, EUVD, VulnCheck KEV, licensed feeds via intel-jsonl/OSV) built (D88); feed plugins built (D89, D94: pull via `custom[].url`, push via `POST /api/v1/feeds/{name}`, Helm `feeds.plugins`, contract docs/25); SBOM export as CycloneDX 1.6 and SPDX 2.3, per asset and merged per application (D95) |

## Status after Phase 3 (2026-12-04)

Work since 2026-11-17 that the table above does not list. The plan it followed is docs/29 to docs/35; the review of 2026-11-26 and its fixes are [51](51-fix-plan-after-review-2026-11-26.md) and [52](52-fix-progress-2026-11-26.md).

| Area | State |
|---|---|
| Parsers as resources: `ClusterParser`, `ClusterSBOMParser`, `Parser`; nothing compiled in or named in the server; WASM and Lua runtimes; modules by digest through an image volume or an init container (D127, D141, D145, D146) | built; tested in CI with the modules the two parser repositories build (refs pinned in `.github/parser-modules.env`) |
| SBOM pipeline: one host, readers as resources, inventory by asset and track, dependency graph, optional vulnerabilities and VEX from the document (docs/35 C1 to C9, D131 to D133, D148, D150) | built; VEX applies only for a triager's upload (D150) |
| Dependency-Track removed; scan sources no longer pull from it (D129); its last fields, types, tables and columns removed (D156, migration 64). What it does that Rampart does not yet do: [53](53-dependency-track-gap-analysis.md) | done |
| Analyzers: the built-in matcher and gRPC services (`ExternalAnalyzer`), on upload, on request and on a schedule, with Test, history and the Analyzers tab (D142 to D144, D153); Sonatype OSS Index as a separate repository | built; the Sonatype image has not been run against a cluster |
| Feeds as `ClusterFeed`, the feeds page, the scheduler that keeps syncing (D121, D134, D137) | built; docs/35 D7 to D9 open |
| Advisory sources and the vulnerability page (docs/43, docs/44) | page built; live fetch only on refresh by a triager (D152); `ClusterAdvisorySource` is read by nothing and the docs/44 sweeper is not wired |
| Application as one branch with `type`, `environment`, `attributes` (D140, AB1) | AB1, AB2, AB5 built, and AB6 for `machine` (D173, D205, D207); `image` and `url` are not |
| `ScanSource`: kept as where reports come from (D156, reversing the retirement of D139/D140); binding, categories and federation from docs/48 | decided; the unsafe parts of docs/48 were fixed (D151, D154) |
| Ticketing as containers: `ClusterExternalTracker`/`ExternalTracker`, the `/ticketing` page (docs/49, D152) | slices 1 to 5 in part (no `TicketTracker` CRD); slice 6 (Jira and GitHub as containers, removing the built-in trackers) not started |
| Scanner evidence on findings (D147), secrets redacted by the core (D149) | built |
| `/integrations` retired for `/notifiers`; connector `kind` from the server (D154) | built |
| CI tells the truth: `pipefail` on piped test steps, store and ingest race steps with their own timeouts (D149) | built; a failing test now fails the job |

## Left for the MVP

Every P0 row of [01](01-features.md) and every Phase 2 item, checked against the code on 2026-11-13 (D62–D68), grouped under the Phase 2 bullet it belongs to and worked through **in the order of those bullets**: a bullet is finished before the next starts (D58). The MVP is done when this list is empty.

| Phase 2 bullet | Left | From |
|---|---|---|
| 1. Detection and disposition, triage, bulk, notes, timeline | — (D59) | |
| 2. Risk acceptance; VEX | — (D60) | |
| 3. `RiskPolicy` and `SLAPolicy` with cluster defaults; scoring; deadlines; aggregate read models | — (D62, D63: CEL factors, `ClusterRiskPolicy`/`ClusterSLAPolicy` with the 06 section 4 presets, hierarchy tree/filter/roll-ups and a posture score now actually normalized by asset count) | D5, E1, B1, D8, G2 |
| 4. Built-in automation | Ticket-on-critical placeholder (no connector yet, as designed — D66) | Phase 2 |
| 5. Scoped RBAC, `AccessBinding`, `IdentityProvider`, device login, audit | — (D64: `IdentityProvider`/`ClusterIdentityProvider` built — reconciler, store, dynamic multi-IdP OIDC login, domain-claim approval; D213: `AccessBinding`/`ClusterAccessBinding` built, groups included) | H3, D8 |
| 6. Taxonomies and compliance views | — (OWASP Top 10 2025 built, D58) | |
| 7. Native parsers; retention | — (D42, D53) | |
| 8. Overview, application, risk acceptance and administration screens | — (D68: manual upload screen built; an inconsistency in its non-gateway fallback path is flagged for a decision, not blocking) | |
| P0 rows outside the bullets | A generated OpenAPI client (G6) | G6, G7, Phase 0 |

`rampart findings` (list, set state), the OpenAPI document and the canonical JSON Schemas are done (D67). Moved out of the MVP by D54: CVSS vector parsing (D4, P1), CSAF VEX (A8, P1), the `HierarchyNode` resource (P2).

## Phase −1 — Decisions and spikes (week 1)

- Confirm the decisions that get baked into code: name, API group, module path, license, minimum Kubernetes and PostgreSQL ([16](16-implementation-decisions.md) D7).
- Spikes with written results:
  1. Ingest throughput: 100k SARIF results through staging, merge and occurrence upsert on the reference hardware (D28).
  2. `COPY` into the staging table plus `INSERT … SELECT` into RLS tables as a non-owner role.
  3. River behind PgBouncer: direct connection for the notifier, poll-only fallback.
  4. Helm install order with bundled CloudNativePG and SeaweedFS.
  5. Streaming SARIF parse with a token walk, memory under 256 MiB for a 500 MiB file.
  6. (Before Phase 3) Mapping engine speed: streaming path selection with CEL at 100k records; `wazero` throughput for a WASI parser.
- **Exit**: decisions recorded as ADRs; spike numbers replace the goals in D28 or the goals are changed.

## Phase 0 — Foundations (weeks 2–5)

- Repository layout, `cmd/rampart -target`, configuration (D6), logging, OpenTelemetry, ops port.
- Integration contracts and registry (`internal/integrations`) and the canonical JSON Schemas; built-in parsers are written against them from the start.
- Schema v1 from [12](12-database-schema.md) with its delta table, four database roles, RLS, migrations Job and `migrate wait`, partition maintenance job.
- River integration; job and event abstractions; per-tenant concurrency cap.
- `internal/config/apply`; operator with `Tenant`, `Application`, `ScanSource` reconcilers; `rampart apply -f` for file mode; envtest.
- Secret material sync (operator → encrypted table).
- Helm chart (monolithic, bundled CNPG and SeaweedFS) and Docker Compose with seed resources.
- CI: lint, unit, testcontainers, envtest, cross-tenant leak test harness, ko build, cosign, SBOM, SLSA provenance.
- Frontend: app shell, tokens and base components from [13](13-frontend.md) §6, login screen against the static OIDC provider.
- **Exit**: `helm install` works; applying an `Application` shows `Ready=True`; `rampart -target=all` boots from Compose with a usable default tenant; a user can log in and see an empty workbench.

## Phase 1 — Ingest core (weeks 6–11)

- Upload API (presigned, direct, size and hash verification), idempotency, `ingest_run` lifecycle.
- Parsers: SARIF (token walk, enrichers for Semgrep, Trivy, Gitleaks) and CycloneDX (SBOM and VDR).
- Normalization, fingerprint specification (D11), assets, versions and tracks (D10), merge and close (D13), ephemeral runs.
- Enrichment from OSV, KEV and EPSS; tenant-local vulnerability and rule tables (D19).
- Query API with the filter grammar (D16), cursors, the supported filter and sort matrix.
- Workbench: query bar, facets, table with score bar, docked inspector, ingest run page.
- Auth: one OIDC provider from config, roles `viewer`, `triager`, `admin` at tenant scope, API tokens, `rampart login --token`, `rampart upload`.
- **Exit**: golden tests prove rescans dedupe, close and reactivate correctly, including concurrent and out-of-order runs; EPSS and KEV visible on findings; cross-tenant leak test green.

## Phase 2 — Triage, risk, deadlines → MVP (weeks 12–17)

- Detection and disposition model (D18), triage actions, bulk operations, notes, timeline.
- Risk acceptance with expiry and approval; VEX import and export (OpenVEX, CycloneDX).
- `RiskPolicy` and `SLAPolicy` CRDs with cluster defaults; scoring engine in the `policy` target; deadlines, breach sweep; aggregate read models.
- Built-in automation: one CI gate rule and `rampart gate --expect`, ticket-on-critical placeholder (no connector yet).
- Scoped RBAC, `AccessBinding` and `IdentityProvider` CRDs, device login for the CLI, audit log.
- Taxonomies (OWASP Top 10 2021 and 2025, CWE Top 25, PCI DSS, ISO 27001, SSDF) and compliance views.
- Native parsers: Trivy, Grype, Semgrep, Gitleaks. Retention job for occurrences and events.
- Overview page, application pages, risk acceptance and administration screens.
- **Exit (MVP)**: an analyst triages end to end in the UI; deadlines breach and notify in-app; the gate blocks a pipeline on new critical findings; every P0 row in [01](01-features.md) is done.

## Phase 3 — Workflow and integrations (weeks 18–24)

The working plan, with milestones 3.0 to 3.6, the facts read from the vendors' documentation and the corrections to the first draft, is [20-phase-3-plan.md](20-phase-3-plan.md); the decision for the connector model is D69. Built-in connectors run inside the existing binary (the `notify` and `sync` targets); gRPC plugins are Phase 5.

- **Milestone 3.0 (Spike 6 & D69)**: Measured and recorded streaming path selection with CEL (100,000 records in ~1.2s, ~1.8 MiB heap); recorded D69 connector model, verified vendor facts, SSRF guard rules, and retry/rate-limiting contracts.
- Connectors: Jira (two-way, transitions create requests not states), GitHub Issues, Slack, Microsoft Teams, email, signed webhooks; `Connector` CRD; notification routing with digests.
- **Dependency-Track**: FPF parser, REST client and connector with permission probe, portfolio and project sync with mapping rules and the unmapped-projects screen, webhook trigger with trailing debounce, triage import, gate linking (D23).
- **Integration SDK, part 1** ([19-integration-sdk.md](19-integration-sdk.md)): mapping engine and `IntegrationPackage` (`runtime: mapping`); unified `Tracker`, `Notifier` and `Source` contracts with a registry; declarative notifiers and trackers; conformance kit for parsers; connector forms generated from config schemas.
- Parsers wave 2, written as mappings wherever the format allows: Checkov, Nuclei, ZAP, Bandit, Dependency-Check, kube-bench, Prowler (OCSF), Snyk, GitLab report schemas, Generic JSON. (Syft and SPDX are already built as native parsers.)
- Finding groups and one ticket per correlation group (correlation groups themselves are built, D24 and D37), saved views, exports (CSV, JSON, SBOM, OCSF; VEX is built, D47), live updates (SSE).
- CI OIDC federation with token exchange and the mass-close guard (D22); rate limiting and per-token quotas; NVD enrichment; ownership from CODEOWNERS; SBOM inventory views.
- Grafana dashboards and alert rules.
- **Exit**: a team can run its CI ingestion and Jira workflow on Rampart and see Dependency-Track findings under the same score and deadlines.

## Phase 4 — Hardening → v1.0 (weeks 25–29)

- Simple-scalable mode supported; high availability; backup, point-in-time recovery and a tested disaster-recovery runbook.
- Air-gapped install: OCI bundle, `ClusterFeedMirror`, egress deny.
- SAML; identity-provider screens.
- **Integration SDK, part 2**: declarative trackers and sources, if a second tracker or source asks for them (D98); WebAssembly parser plugins, signed OCI packages, `rampart integration` CLI, the public catalogue repository and the catalogue page in the UI.
- Performance validation of the query SLO on the 5M-finding dataset; parser fuzzing; external security review; upgrade and rollback tests across one minor version.
- Documentation site; CRD reference. (The Arabic locale was dropped: the UI stays in English, D165.)
- What is left until v1.0, checked against the code: [55](55-remaining-to-v1.md).
- **Exit**: v1.0 tagged; every P1 row done; signed images with SBOM and provenance; no open critical or high findings in our own tenant.

## Phase 5 — v1.x

- Policies with a simulate mode (`AutomationPolicy`, D228), `Exception` (D231), `RetentionPolicy`, `ClusterRetentionPolicy` and `HierarchyNode` (D244) are built.
- Workers in pods of their own, as many as the work asks for (KEDA), and servers by processor time: built (D243). Not built, until a measurement asks for one: NATS event bus, Valkey, a ClickHouse or OpenSearch read store.
- Dropped (D229): Dependency-Track forwarding and write-back, the DefectDojo-compatible API and the migration tool.
- Reports of tools in the cluster: the `collector` target and `ClusterScanSource` are built (D236). Not built: other clusters through a kubeconfig, and workload selectors on an `Application`.
- One issue from several tools: `DedupPolicy` and `ClusterDedupPolicy` are built (D237).
- Code-to-cloud: SLSA provenance is verified (D194), and joined to the images that run in the cluster (D238). Not built: other in-toto predicates, and signatures of images. An admission policy checks those where the image starts, and its reports are read (D236).
- Tenant quotas (D233), custom roles (D234), SCIM and the list of people (D235) are built. What a tenant does by itself is what these and its own resources give; creating a tenant stays with the platform (D235).
- Dropped (D229): API sources for SonarQube, GitHub Code Scanning, GitLab and Snyk, gRPC source plugins, and the Python and TypeScript SDKs. Their reports are uploaded in a standard format.
- SSVC and the timelines of CISA BOD 26-04: built, as decision tables in the `SLAPolicy` (D239).
- Remediation campaigns: built (D240).
- Scheduled PDF reports: built (D241).
- MCP server: built (D242).
- `v1beta1` definitions: built for the ten kinds that stood still over two minor releases, with a check that keeps them so and no conversion webhook (D245). The others follow one by one.

## How we work

- **Decisions before code.** A phase starts with the ADRs it needs, then an OpenAPI diff, then implementation. [16](16-implementation-decisions.md) is the current normative baseline.
- **Vertical slices from Phase 1 on.** A change ships parser, merge, API and UI for one narrow thing, with fixtures and a golden test. Phase 0 is the one infrastructure-only phase, and it still ends with a login screen.
- **Fixtures are the specification.** `internal/parsers/<name>/testdata/<tool-version>/` holds real, sanitized scanner outputs. A parser is fixtures, a golden canonical output and a fingerprint-stability test.
- **Budgets are tests.** The query benchmark runs nightly against a seeded 5M-finding database. Ingest has no throughput budget (D35).
- **Kubernetes-first loop**: `kind` plus Tilt or Skaffold; `-target=all` for fast iteration.
- **Untrusted input everywhere**: fuzz tests for parsers, size, depth and time limits, no XML entity expansion, security review for every connector.
- Conventional commits, semantic versioning, generated changelog; CRDs and API keep one minor version of deprecation overlap.

## Open decisions for the team

1. Confirm or change the name, API group and module path (D7). Everything in these documents uses `rampart`.
2. License: Apache-2.0 proposed. Define open-core boundaries, if any.
3. First ticketing connector after Jira: GitHub Issues is assumed; GitLab Issues if the first users need it.
4. Whether the UI needs a manual upload screen in the MVP (assumed: yes, a simple one).
5. Team size and start date, which fix the calendar.
