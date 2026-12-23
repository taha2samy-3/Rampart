# 54. Plan: what Dependency-Track does for components and Rampart does not yet

Status: plan, waiting for the owner's answers in section 9. Written 2026-12-04 from the gap analysis in [53](53-dependency-track-gap-analysis.md). Nothing here is built. Each workstream becomes a decision in [16](16-implementation-decisions.md) when it starts, and a pull request tested in CI when it is built.

## 0. Rules this plan follows

- **One pull request per slice, tested in GitHub Actions only.** Nothing is run on the owner's machine.
- **Migrations are expand-only (D124).** A removal takes two releases.
- **Honest status (repository guidelines, section 1).** Before a package's metadata is resolved, the UI says "Not checked yet". A registry that cannot be reached is shown with its reason, never as "up to date".
- **Single flight, cooldown, stream (guidelines, section 4).** Every new background job claims its work in the database, as analyses do (D143). Registries are rate-limited. Pages follow `live_event`.
- **Rampart stays blind about parsers (D141).** New component fields come from the SBOM readers in the `sbom-parsers` repository, through the reader contract. The core does not learn a format.
- **Defaults live in the rampart-policies chart, off by default:** licence groups, component policies, registry lists. The core ships the mechanism, not opinions.
- **Facts from primary sources.** Every claim about Dependency-Track comes from docs/53 with its label. Anything new is marked "to check" until it is read in DT's source.

## 1. Overview

| # | Workstream | Gap in docs/53 | New CRD | Migrations | Size | Needs |
|---|---|---|---|---|---|---|
| W1 | Version comparison per ecosystem | §4, top 1 | none | none | M | — |
| W2 | Package metadata: latest version, publish dates, last check | §2.1, top 2 | `ClusterPackageRegistry`, `PackageRegistry` | 2 | L | W1 |
| W3 | Outdated, version distance, component age | §2.2, top 3 | none | none | S | W1, W2 |
| W4 | Component history and SBOM retention | §2.3, §2.5, §2.6, top 4 | none (retention is server configuration, D53) | 1 or 2 | M | — |
| W5 | Component policy | §5, top 5 | `ComponentPolicy`, `ClusterComponentPolicy` | 1 | L | W6 for licence groups, W3 for age and distance |
| W6 | Licences: SPDX normalisation, licence groups on the server | §6, top 6 | `LicenseGroup`, `ClusterLicenseGroup`; a `spdxLicenses` source in `ClusterFeed` | 2 | M | — |
| W7 | Component identity: CPE, supplier, authors, type, references; internal packages | §1, top 7 | a field on `Tenant` (`spec.internalPackages`) | 1 | M (and work in `sbom-parsers`) | — |
| W8 | Daily component-count snapshots | §3, top 8 | none | 1 | S | W3, W6 |
| W9 | Second wave (P2) | §1, §2.4, §4, §7 | none planned | as needed | — | — |

Order of work: W1, then W4 and W6 in parallel, then W2, then W3, W7, W5 and W8. W1 comes first because it fixes results Rampart already gives. W4 and W6 need no registry access and unblock W5 and W8.

```
W1 ──► W2 ──► W3 ──┐
W6 ────────────────┼──► W5
W7 ─────────────────┘   (W5 can start with licence and coordinate conditions after W6)
W4 ──► W8 ◄── W3, W6
```

## 2. W1: version comparison per ecosystem (no CRD)

**Problem (docs/53 §4).** `internal/analyzer/matcher/version.go` compares every ecosystem the same way, and a part it cannot read as a number counts as 0. So deb epochs, Maven qualifiers, PEP 440 pre-releases (`1.0.0rc1`) and `rc10` against `rc9` come out wrong. That gives false negatives and false positives in findings Rampart already reports.

**Design.**
- A package `internal/versions` with one interface: `Compare(a, b string) (int, error)`. There is one scheme per ecosystem: semver (npm, Cargo, Hex, Composer, NuGet with its own rules), Go modules (semver with `+incompatible` and pseudo-versions), PEP 440, Maven, RubyGems, Debian, RPM, Alpine, and a generic dotted scheme for the rest.
- The scheme is chosen from the OSV range's ecosystem (`vulnerability_affected.ecosystem`), or from the purl type when there is none.
- **A version that cannot be read is never matched as 0.** The analysis records it as "could not compare" (a count on the analysis, and a line in the analyzer's history, D143), and the component is not reported as affected or unaffected by a guess.
- Libraries or our own code, per scheme: decision Q1. Candidates to evaluate, with licence and maintenance checked before use: `hashicorp/go-version`, `aquasecurity/go-pep440-version`, `knqyf263/go-deb-version`, `knqyf263/go-rpm-version`, `knqyf263/go-apk-version`, `masahiro331/go-mvn-version`, `golang.org/x/mod/semver`. None of these is checked yet. DT uses `io.github.nscuro.versatile` (docs/53 §4, [src]).

**Rollout.**
1. A table test per scheme, including every case in docs/53 §4.
2. The new comparator runs beside the old one for one release (shadow, docs/35 E7). The difference is written to the analysis record and to a metric, not to findings.
3. Then the switch. Every SBOM is analysed again by the existing sweep (50 at a time, D143), and the mass-close guard holds a close that would remove too much (D22).

**Tests (CI).** The scheme table tests. A matcher test over `vulnerability_affected` with deb, Maven and PEP 440 ranges. A PostgreSQL test that a shadow run writes no finding.

## 3. W2: package metadata (CRD `ClusterPackageRegistry` / `PackageRegistry`)

**Problem (docs/53 §2).** Nothing records a package's latest version, when it was published, or when it was last checked. DT does this with `RepositoryMetaComponent` and 13 per-registry meta analyzers ([src]); hyades does it with `PackageMetadata` ([src]).

**Why a CRD.** Which registries Rampart may call is an administrator's decision, in the same way feeds are (`ClusterFeed`). It has to be declarable in Git, mirrorable in an air gap, and able to carry credentials for a private registry. A tenant can name its own private registry for its internal packages; its credentials stay in its namespace.

```yaml
apiVersion: rampart.aspm.dev/v1alpha1
kind: ClusterPackageRegistry
metadata:
  name: npmjs
spec:
  type: npm                      # npm | pypi | maven | gomodules | cargo | rubygems | nuget | composer | hex | hackage | cpan | github
  url: https://registry.npmjs.org
  enabled: true
  priority: 10                   # lower is asked first when several registries serve one type
  cacheValidity: 24h             # a package checked more recently is not asked again
  rateLimit: {requestsPerSecond: 5}
  auth:                          # optional; the operator copies the Secret, the server never reads Secrets (D1)
    tokenSecretRef: {name: npm-token, key: token}
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: PackageRegistry            # a tenant's private registry, in its own namespace
metadata:
  name: internal-artifactory
  namespace: payments
spec:
  type: maven
  url: https://artifactory.acme.internal/maven
  appliesTo: {namespacePatterns: ["com.acme.*"]}   # only packages that match are sent here
  auth:
    tokenSecretRef: {name: artifactory, key: token}
```

- **SSRF.** A cluster registry may name any URL; a tenant registry goes through the guarded client and the allowlist scoped per tenant (D69, D77).
- **Air gap.** `url` points at the mirror, and `egress: deny` refuses public defaults, as for feeds (docs/35 D2).
- **Defaults.** The public registries ship as resources in the rampart-policies chart (decision Q3), not in the core.

**Storage (two migrations).**
- `package_metadata`: one row per (registry, purl type, namespace, name), with `latest_version`, `latest_published_at`, `resolved_at`, `last_error`, and `registry` (cluster name, or namespace/name for a tenant's). A cluster registry's rows have no tenant and are shared, because public metadata is the same for everyone. A tenant registry's rows carry `tenant_id`, and row-level security shows them only to that tenant.
- `package_version_metadata`: (package, version, `published_at`, `hashes` JSONB). Only the versions Rampart actually holds are kept, for the age of the installed version (W3) and for integrity (W9).
- A claim table, or a column on `package_metadata`, for single flight.

**Running.**
- A River queue `metadata` with its own workers, so a slow registry never holds an ingest or analysis worker (the reason the analysis queue is separate, D144).
- Jobs start when an SBOM is stored (only the packages not checked within `cacheValidity`), from a sweep, and from a "Check now" button (triager role, with a cooldown).
- Each registry type is a small client in the core: `internal/registries/<type>`. Rampart is blind about parsers, not about network protocols, as feeds already show. A gRPC "metadata resolver" contract for anything else is in the second wave.
- An "internal" package (W7) is never sent to a public registry.

**API and UI.**
- Each component row carries `latest_version`, `latest_published_at`, `checked_at` and `check_error`.
- A Registries tab on the Feeds page shows each registry, its status, last error, packages resolved, and Test.
- The packages table says "Not checked yet" until the first check.

**Tests (CI).** A client test per type against recorded answers (no live calls in CI). Claim and cooldown on PostgreSQL. An internal package is not sent. A tenant registry's results are not visible to another tenant. The CRD and reconciler under envtest.

## 4. W3: outdated, version distance, age (no CRD)

- Computed on read from W1 and W2:
  - `outdated` is installed < latest by the package's scheme;
  - `distance` is how many majors, minors and patches behind, for schemes that have them;
  - `age_days` is the time since the installed version was published, and since the latest was published.
- **Docs/53 §10 left one question open:** whether DT's age is of the installed or the latest version. Rampart stores both and names them plainly, so it does not need to know.
- UI:
  - an "Outdated" column and filter on SBOM & Packages and Inventory;
  - a count on the application page;
  - each value has a state for "Not checked yet" and "Could not compare".
- Tests: computation tables, and the API on PostgreSQL.

## 5. W4: component history and SBOM retention (no CRD)

> **Status (2026-12-04): built, decision [D159](16-implementation-decisions.md).** The three endpoints, SBOM retention (`retention.sboms.keepPerTrack` 50, `.maxAgeDays` 400, never the newest), migration 00065 (contract, drops `asset_version`; planned as 00067, renumbered to the merge order), and the History view are in. Two departures from the sketch below: the history endpoint is `GET /api/v1/applications/{id}/components/history?purl_base=` (a purl holds slashes, so it is not a path segment), and SBOM retention runs in the server's per-tenant sweep, not the maintenance CronJob (the CronJob only maintains partitions as the owner; SBOMs are tenant data, D53). No index was needed. Not done: a load test on a large tenant.

**Problem (docs/53 §2, §3).** Rampart keeps every SBOM, so it holds more history than DT, which deletes the components a new BOM no longer lists ([src]). But no API reads that history, and nothing bounds it.

**API.**
- `GET /api/v1/applications/{id}/sboms?track=` lists the SBOMs of a track: time, run, component count.
- `GET /api/v1/applications/{id}/sboms/diff?from=&to=` gives added, removed, version changed and licence changed, by `purl_base`.
- `GET /api/v1/applications/{id}/components/{purl_base}/history` gives first seen, last seen and the versions over time.
- The diff runs over `sbom_component`, using the existing index `idx_sbom_comp_tenant_purl`.

**Retention.**
- Server settings beside D53's: `retention.sboms.keepPerTrack` (proposed: 50) and `retention.sboms.maxAgeDays` (proposed: 400). The newest SBOM of a track is never removed.
- The maintenance CronJob removes the rest and writes one audit entry per tenant (as D53 does).
- Not a CRD: `RetentionPolicy` is a Phase 5 object in docs/09.

**`asset_version`.** It is defined in 00001 and nothing reads or writes it (docs/53 §2). The plan is to drop it with a contract migration, because the SBOM list replaces it (decision Q5).

**UI.**
- A History view on the application's SBOM tab: a list of uploads and a diff between any two.
- First seen and last seen in the package inspector.

**Tests.** The diff on PostgreSQL with three SBOMs; retention keeps the newest; an audit entry per tenant.

## 6. W5: component policy (CRD `ComponentPolicy` / `ClusterComponentPolicy`)

**Status: built (D202).** It differs from the design below: one condition per policy instead of `rules`, `app` in the condition instead of `appliesTo`, and no age. docs/04 has the resource as it is.

**Problem (docs/53 §5).** Rampart's policies read findings only. DT's policies read components: licence, licence group, coordinates, purl, version, age, version distance, hash, internal, CPE, SWID ([src], 15 subjects). The licence and operational violations that the old integration imported were lost with D129.

**Design.** A violation is a **finding**, not a second object. It has category `license` or `supplychain` and the scanner family `policy:<name>` (`policy:<namespace>/<name>` for a tenant's, as analyzers do, D144). It reuses triage, SLA, VEX, tickets, notifications and the gate, and a rule that stops matching closes its findings, through the same close scope as analyzers.

```yaml
apiVersion: rampart.aspm.dev/v1alpha1
kind: ClusterComponentPolicy
metadata:
  name: no-strong-copyleft-in-production
spec:
  appliesTo:
    selector: {matchLabels: {environment: production}}   # applications by attributes or tags (D154)
  rules:
    - name: strong-copyleft
      when: '"strong-copyleft" in component.licenseGroups && component.scope != "excluded"'
      category: license
      severity: high
      title: 'Strong copyleft licence {{component.licenses}} in {{component.name}}'
    - name: banned-package
      when: 'component.purlBase in ["pkg:npm/event-stream", "pkg:npm/flatmap-stream"]'
      category: supplychain
      severity: critical
      title: 'Banned package {{component.name}}'
    - name: far-behind
      when: 'component.distance.major >= 2'                # needs W2 and W3
      category: supplychain
      severity: medium
      title: '{{component.name}} is {{component.distance.major}} major versions behind'
```

- **CEL variables:**
  - `component` holds `purl`, `purlBase`, `type`, `namespace`, `name`, `version`, `licenses` (SPDX ids, W6), `licenseExpression`, `licenseGroups`, `direct`, `scope`, `hashes`, `supplier`, `cpe` and `internal` (W7). With W2 and W3 it also holds `latestVersion`, `outdated`, `distance`, `ageDays` and `latestAgeDays`.
  - `app` is the same variable the risk policy already has.
  - The engine is the CEL setup of `internal/risk`, compiled and validated by the operator. A rule that does not compile is refused with its reason, keeping the last valid spec (D41).
- **Evaluated** when an SBOM is stored, when a policy changes (every newest SBOM in scope, 50 at a time), and when package metadata changes for a package that is in scope. It is a job on the `analysis` queue, and every evaluation is an ingest run, so nothing is written twice (D143 item 2).
- **Severity → gate.** DT's INFO, WARN and FAIL map to the severity of the finding, and the gate already decides on severity.
- **Defaults.** None in the core. Examples go in the rampart-policies chart, off by default.

**Storage.** Kinds `component_policy` in `cluster_policy` and `policy_object` (one migration that widens the CHECK, as 52 and 57 did).

**Tests.** CEL compile and refusal; evaluation on the real merge engine (a match creates, a rule removed closes); on PostgreSQL with row-level security; the CRD under envtest.

## 7. W6: licences (CRD `LicenseGroup` / `ClusterLicenseGroup`)

> **Status (2026-12-04): built, decision D158.** Normalisation on ingest (migration 66), `ClusterLicenseGroup` and `LicenseGroup` (kind `license_group`, migration 67; planned as 65 and 66, renumbered to the merge order), resolution by structure, `GET /api/v1/license-groups`, licence fields and groups on the component rows, and the Licenses and SBOM tabs reading them; `web/src/lib/license.ts` no longer classifies. **Not in this slice:** the `spdxLicenses` source in `ClusterFeed` (ids are checked against the SPDX licence list 3.29.0 that go-spdx embeds; OSI and FSF flags wait for the feed) and the example groups, which belong in the rampart-policies chart. Both are follow-ups.

**Problem (docs/53 §6).** Licences are stored as the parser gave them. The permissive/copyleft classification is a list hard-coded in the browser (`web/src/lib/license.ts`): it cannot be audited, changed, or used by a gate or a policy.

**Design.**
- **Normalisation on ingest.**
  - `sbom_component` keeps the raw strings and gains `license_expression` (a valid SPDX expression, or null) and `license_ids` (the SPDX ids it names).
  - A string that is not an SPDX id is mapped through the SPDX list's names and known aliases; one that cannot be mapped stays raw and is shown as "Not recognised".
  - Expression parser: decision Q1, with `github/go-spdx` as a candidate (licence to check).
- **The SPDX licence list as a feed.** A `spdxLicenses` source in `ClusterFeed` (`url` = the SPDX JSON list, mirrorable), with the OSI and FSF flags it publishes. Data comes from feeds, as D86 says.
- **Licence groups as resources.** DT has `LicenseGroup` and default groups ([src]).

```yaml
apiVersion: rampart.aspm.dev/v1alpha1
kind: ClusterLicenseGroup
metadata:
  name: strong-copyleft
spec:
  description: Licences whose terms extend to the whole work that is distributed.
  licenses: [GPL-2.0-only, GPL-2.0-or-later, GPL-3.0-only, GPL-3.0-or-later]
  basis: "FSF and OSI texts; the grouping is ours"      # Standard / Convention / Ours, as the policies repo labels values
```

- An expression is resolved to groups by its structure: `MIT OR GPL-3.0` can be used under MIT, so it is not strong copyleft; `MIT AND GPL-3.0` is. The rule is written in the decision, with tests.
- **UI.** The Licenses tab reads the groups from the API. `web/src/lib/license.ts` goes, which removes values the browser invented. With no group installed, the tab says "No licence groups installed".
- **Defaults.** Permissive, weak copyleft, strong copyleft, network copyleft, and not-open-source groups, in the rampart-policies chart. Each group cites its basis (Q3).

**Storage.** The two columns on `sbom_component`, kinds `license_group` in the policy tables, and the SPDX licence table (global, written by the system role).

**Tests.** The expression and normalisation tables; group resolution of AND/OR; the API; the UI test that no classification is computed in the browser (the theme-class guard is the pattern).

## 8. W7: component identity (field on `Tenant`), and W8: snapshots (no CRD)

**W2, W3.** Status: built for the latest version and the distance (D175), migration 00074. Not built: `package_version_metadata` (age), Check now, integrity, and the 6 other ecosystems.

**W7.** Status: built (D160), migration 00068 (written as 00069, renumbered to the merge order); the readers in `sbom-parsers` emit the fields (Rampart-Aspm/sbom-parsers#1, merged 2026-12-05 as b7e10dd, pinned in `.github/parser-modules.env`). Not built yet: the W2 half (no registry is called today) and `component.internal` in CEL (W5).

- `sbom_component` gains `cpe`, `supplier`, `authors`, `publisher`, `copyright`, `component_type` (the CycloneDX `type`: library, application, container, operating-system, firmware, ...) and `external_refs` JSONB (VCS, website, advisories).
- **The reader contract gains the fields first** (`internal/domain/sbom_parser.go`, contract version bumped). Then the CycloneDX, SPDX and Syft readers in the `sbom-parsers` repository emit them, and the ref in `.github/parser-modules.env` moves. A reader that does not emit them yet stores nothing, not a guess.
- **CPE is stored, never matched** (docs/53 §4: matching on CPE stays refused).
- **Internal packages.** `Tenant.spec.internalPackages: ["pkg:maven/com.acme/*", "pkg:npm/@acme/*"]` marks components as internal (`component.internal` in W5). An internal package is never sent to a public registry (W2) or to an external analyzer such as Sonatype, so private package names do not leave the cluster. It is a field on the tenant, not a new kind, because it is one list per tenant.

**W8.** Status: built in part (D164, D201). The table is `tenant_snapshot`, per tenant and application and not per track, with a row every day. The list below is the original proposal.
- A table `component_snapshot` (tenant, application, track, day) with total, direct, vulnerable, outdated, and a count per licence group.
- Written by the maintenance job once a day, only when a count changed; otherwise the last row's `last_day` moves. This is DT's write-only-on-change rule ([src]).
- `GET /api/v1/applications/{id}/components/trend`, and a chart on the application page drawn in the workbench's rules (D93).
- **Why a table here and not for findings.** Finding trends can be rebuilt from `finding_event`. Component counts cannot, once retention (W4) has removed old SBOMs.

## 9. Decisions needed from the owner

| # | Question | Proposed answer |
|---|---|---|
| Q1 | W1/W6: use maintained libraries per version scheme and for SPDX expressions, or write our own? | Libraries, each with its licence and upkeep checked and recorded in the decision; our own code only where none is good. |
| Q2 | W1: one release of shadow mode before switching the comparator? | Yes. Findings will change on switch, and the comparison is the evidence. |
| Q3 | W2/W6/W5: do the public registries, the licence groups and example policies ship enabled? | They ship in the rampart-policies chart, off by default, like the other defaults. |
| Q4 | W2: may Rampart call public registries by default (npm, PyPI, Maven Central, ...)? | Only when a `ClusterPackageRegistry` exists. No registry means nothing is called, and the UI says so. |
| Q5 | W4: drop the unused `asset_version` (contract migration)? | Yes. The SBOM list per track replaces it. |
| Q6 | W4: SBOM retention numbers (keep per track, maximum age)? | 50 per track and 400 days, always keeping the newest. |
| Q7 | W5: may a component policy's finding fail the CI gate? | Yes, by severity, through the existing gate. A policy in `mode: audit` creates findings of severity `info` only. |

## 10. Second wave (P2), not planned in detail

- **Integrity**: compare `sbom_component.hashes` with the registry's hashes from W2 on read. This is hyades' ADR 028 ([src]); DT v4 does not do it.
- **SARIF export of findings**: `exports.go` refuses it today.
- **CycloneDX VDR export**, and an inventory-with-vulnerabilities export.
- **Notifications**: BOM processed and BOM failed, new vulnerable dependency, and a scheduled per-application summary.
- **Vendor response on a finding**: `will_not_fix`, `update`, `workaround_available`.
- **Badges.**
- More external analyzers (Snyk, Trivy) as `ExternalAnalyzer` services in their own repositories, as Sonatype is (D142).
- A gRPC metadata-resolver contract for registries the core does not know.
- **Not planned:**
  - services and SaaSBOM: no reader emits them;
  - CPE matching: false positives, docs/53 §4;
  - XML export: JSON serves every consumer seen.

## 11. Risks

| Risk | Where | Mitigation |
|---|---|---|
| Findings change when the comparator is fixed | W1 | Shadow mode, the mass-close guard, and a note in the release |
| Registries rate-limit or block Rampart | W2 | `cacheValidity`, per-registry rate limits, a separate queue, and honest status |
| Private package names leak to public registries or analyzers | W2, W7 | `internalPackages`, per-registry `appliesTo`, a test that an internal package is never sent |
| Licence groups read as legal advice | W6 | Each group cites its basis and is labelled Standard / Convention / Ours, as the policies repository does |
| Storage grows with every SBOM | W4 | Retention before history features are relied on |
| The SBOM readers in the other repository lag behind the contract | W7 | The contract tolerates missing fields; the parser-modules ref moves only when the readers emit them |

## 12. What was verified for this plan

- **From the code:** the component model (`internal/domain/entities.go:154`), the CEL setup in `internal/risk/policy.go`, the retention configuration, the unused `asset_version`, and that the rampart-policies chart has no licence content today.
- **From docs/53:** every Dependency-Track fact, with its label there.
- **Not verified:**
  - the candidate libraries (licence, upkeep, coverage);
  - DT's default cache validity for repository metadata;
  - which registries need authentication for metadata;
  - the YAML above against an API server: it is a proposal, not a CRD yet.
