# 07 — Enterprise requirements: tenancy, identity, security, operations

## 1. Multi-tenancy

- **Model**: `Tenant` CRD (cluster-scoped) ↔ the namespaces it lists (one by default) ↔ `tenant_id` in Postgres. All tenant tables have `tenant_id` as the first column of every index.
- **Isolation levels**:
  - *Shared* (default): shared DB with Row-Level Security. The application DB role has `FORCE ROW LEVEL SECURITY` policies; each transaction sets `app.tenant_id` via `set_config(..., true)` so it works under PgBouncer transaction pooling. Code still filters explicitly; RLS is the backstop.
  - *Dedicated DB* (P3): per-tenant CNPG cluster, selected by the tenant row; same code path through a connection router.
- **Quotas**: per-tenant ingests/hour, report bytes, API RPS, retention tier; enforced at the gateway and scheduler.
- **Hierarchy / business units**: `HierarchyNode` trees inside a tenant (ArmorCode Hierarchies). Every finding and SLA report is scoped by node; dashboards filter by node.
- **MSSP mode**: a global admin role can list tenants; no cross-tenant data joins exist in the schema.

## 2. Identity and access

- **AuthN**:
  - Humans: OIDC Authorization Code + PKCE (Okta, Entra, Keycloak, Google, GitHub). SAML 2.0 in-process (`crewjam/saml`) for IdPs without OIDC; Dex or Keycloak only as brokers for LDAP.
  - Machines: API tokens (`rpt_<prefix>_<secret>`, stored as SHA-256, scoped, expiring), Kubernetes ServiceAccount TokenReview for in-cluster callers, GitHub/GitLab OIDC federation for CI (no static secrets: trust the CI provider's OIDC issuer, map `repository`/`project_path` claims to a `ScanSource`).
  - MFA is delegated to the IdP.
- **AuthZ**: roles × scopes.

| Role | Can |
|---|---|
| viewer | read everything in the tenant |
| triager | + `findings.triage`, `acceptances.request`, `reports.upload`, `analysis.run` |
| maintainer | + `acceptances.decide`, `groups.manage`, `closes.decide`, `reports.download`, `compliance.attest`, `applications.edit`, `applications.create`* |
| owner | + `access.manage`: give and take away roles, up to what one holds |
| admin (whole tenant only) | + `audit.read`*, `settings.edit`*, `integrations.manage`*, `feeds.sync`*, and roles on the whole tenant |

  \* means something for the whole tenant only: a role on one application gives nothing with it. Policies, scan sources, connectors and tenants are Kubernetes resources, so who may change them is Kubernetes RBAC and not one of these roles.

  Every check in the code asks for a permission; a role is a set of them. A tenant puts together roles of its own with [`CustomRole`](04-crds.md) (D234).

  Scope = tenant, hierarchy node (inherits down), or application. Bindings come from `AccessBinding` and `ClusterAccessBinding` resources or the Access screen, and name people, tokens or groups of the identity provider (D213). Evaluated in code: a check is one permission in one place, tested, so no policy engine was added (D48; casbin was the earlier plan). Attribute checks ("owner of the finding may…") are explicit in handlers.
- **SCIM 2.0** (built, D235): the identity provider creates, changes and switches off people, and keeps its groups, at `/scim/v2/<tenant>/<provider>`. Access bindings give roles to those groups. Somebody switched off loses their sessions, the tokens of their command line and their membership at once ([14-sso-and-identity.md](14-sso-and-identity.md) §6).
- **Audit**: append-only `audit_event` table (partitioned by month, no UPDATE/DELETE grants), covering auth events, every mutating API call, policy actions, connector pushes, admin changes. Export API (`GET /api/v1/audit?since=`) with cursor; optional streaming to a webhook / NATS subject for SIEM.

## 3. Data protection

- Secrets: the source of truth is a Kubernetes Secret referenced by name (or a file in non-Kubernetes installs). The operator copies the referenced material into the envelope-encrypted `secret_material` table (AES-256-GCM, per-tenant data key wrapped by KMS or a mounted master key) so that targets without Kubernetes access can use it. Nothing is stored in plain text.
- Raw reports in object storage with SSE; bucket per tenant optional; presigned URLs expire in 15 minutes.
- Secrets findings: the matched secret is stored only as a hash (`secret_hash`) plus a redacted preview (first/last 2 chars); raw report retention for secret scanners defaults to 7 days.
- PII in findings (emails in Gitleaks output etc.) is subject to the retention policy; a `purge` endpoint per asset exists for GDPR requests.
- TLS everywhere; mTLS between targets in distributed mode optional via mesh.

## 4. Operations

- **Install**: Helm umbrella chart (`charts/rampart`) with sub-charts CNPG (Postgres), SeaweedFS (object storage), Valkey, NATS toggled by `mode` and `bundled.*` flags; Kustomize overlays for the operator; OLM bundle optional for OpenShift.
- **Upgrades**: Helm `pre-upgrade` hook Job runs migrations; migrations are backward compatible for one minor version (expand/contract), so rolling pods on different versions is safe.
- **HA**: every target stateless except the operator/scheduler leader (Lease election); CNPG 3-instance cluster with synchronous replica optional; SeaweedFS in a clustered layout or an external S3.
- **Scaling**: KEDA `ScaledObject` per worker target on River queue depth (Postgres scaler) or JetStream lag; HPA on CPU/RPS for gateway and query-api.
- **Backups / DR**: CNPG Barman to object storage, PITR; raw reports are reproducible inputs so they can be excluded from backups; DR runbook in `docs/ops/`.
- **Observability**: OTel traces across gateway → job → connector with the ingest run id as a baggage item; Prometheus metrics (`rampart_ingest_runs_total`, `rampart_findings_open{tenant,band}`, `rampart_sla_breaches_total`, `rampart_parser_duration_seconds{family}`, River queue metrics, controller-runtime metrics); Grafana dashboards shipped in the chart; alert rules for queue age, failed ingests, feed staleness.
- **Air-gapped**: OCI bundle (`rampart-bundle.tar`) containing images, chart, CRDs, feed snapshots; `ClusterFeedMirror.egress: deny`; `rampart feeds snapshot` / `rampart feeds import` CLI.
- **Rate limiting**: per token and per tenant token buckets in Valkey (or in-process in monolithic mode); `429` with `Retry-After`; upload size limits per tenant.
- **Retention**: `RetentionPolicy`; occurrences and events partitioned monthly so expiry is a partition drop; raw reports are deleted by the application, not by a bucket lifecycle rule, so the same rules work on every S3 API and a run knows its report is gone ([16](16-implementation-decisions.md) D53).

## 5. Product supply chain (we eat our own food)

- Build with `ko` (or buildx) → distroless `static:nonroot`, multi-arch (amd64/arm64).
- Sign images and chart with cosign (keyless, GitHub OIDC); attach CycloneDX SBOM and SLSA v1 provenance; publish a `cosign verify` policy snippet.
- CI runs Trivy, Semgrep, Gitleaks, govulncheck, Scorecard and uploads the results into a public demo Rampart tenant; releases are gated by our own `Policy` gate.
- Security policy, CVE disclosure process and VEX documents published per release.

## 6. Compliance mappings shipped

Data-driven taxonomies (versioned JSON in `internal/compliance/data/`; built so far: OWASP Top 10 2021 and 2025, CWE Top 25 2025, PCI DSS 4.0.1 req. 6, ISO/IEC 27001:2022 A.8, NIST SSDF 1.1, D52, D58; OWASP ASVS 4.0.3 by chapter from OWASP's JSON, D171). Planned: OWASP ASVS 5.0 via OpenCRE, OWASP API Top 10 2023, PCI DSS 4.0.1 req 6/11, ISO/IEC 27001:2022 Annex A.8, NIST SSDF 1.1, SOC 2 CC6–CC8, CIS Benchmarks (ids pass through from scanners), SLSA levels, OpenSSF Scorecard checks. Reports: "controls with open findings", "coverage per control", evidence bundle (findings + acceptance history + scan runs) as ZIP/JSON.
