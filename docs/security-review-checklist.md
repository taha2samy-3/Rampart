# Rampart v1.0 External Security Review & Exit Gate Checklist (Phase 4)

Use this checklist for the pre-v1.0 external security review and final release sign-off.

A box is ticked by the reviewer, not by us. Each item names the test that runs it in CI, so the reviewer starts from evidence. **No test** marks an item nothing runs yet.

## 1. Authentication & Session Security
- [ ] OIDC PKCE + state + nonce verified on `/auth/oidc/{idp}/callback`.
  Tests: `internal/auth/oidc_flow_test.go` `TestFullLoginFlowCreatesASessionAndCSRFProtectsLogout`, `TestLoginRejectsBadStateReplayAndOpenRedirects`.
- [ ] SAML 2.0: the **Assertion's XML signature is verified** against the certificates in the IdP metadata, and a signed Response around an unsigned Assertion is refused; SHA-1 is refused; Destination, Recipient, `InResponseTo`, `NotBefore`/`NotOnOrAfter` (60 s skew) and `AudienceRestriction` are enforced; assertion ids are recorded once (`saml_assertion_seen`); IdP-initiated and `SAMLart` are refused; addresses come from `server.publicUrl` only (`internal/auth/saml.go`, D172).
  Tests: `internal/auth/saml_flow_test.go` (`TestSAML_*`, 7 tests).
- [ ] Federated logout: SAML Single Logout messages are signed and checked in both directions; OIDC back-channel logout tokens are verified and used once; neither can end the sessions of another provider or tenant (D199).
  Tests: `internal/auth/logout_saml_test.go`, `internal/auth/logout_oidc_test.go`, `internal/store/session_idp_link_test.go`.
- [ ] Break-glass local admin login enforces JSON-only `Content-Type`, Argon2id password hashing, and rate limiting/lockout.
  Tests: `internal/auth/local_login_test.go` (lockout after five, rate limit per address, non-JSON refused, no username oracle).
- [ ] Session cookies carry `HttpOnly`, `Secure`, `SameSite=Lax`, and CSRF token enforcement on mutating endpoints.
  Tests: `oidc_flow_test.go` (cookie flags, CSRF on logout), `device_csrf_test.go`. `internal/query/csrf_routes_test.go` `TestEveryMutatingRouteNeedsTheCSRFToken` walks every mutating `/api/v1` route (D200).

## 2. Multi-Tenancy & Database Isolation
- [ ] Every tenant-scoped table enforces `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` (`rampart_app` cannot read cross-tenant rows).
  Tests: `internal/store/rls_catalog_test.go` `TestEveryTenantTableHasForcedRowLevelSecurity` reads the catalogue of the migrated database. There are two named exceptions: `live_event` (enabled, not forced; 00039) and `tenant_namespace` (control plane; 00001). Also `postgres_test.go` `TestPostgresStore_Integration_RLS` (reads without a tenant see nothing).
- [ ] Runtime credentials (`rampart_app`), system credentials (`rampart_system`), and migration credentials (`rampart_owner`) are strictly separated in Secrets.
  Tests: `postgres_engine_test.go` `TestPostgres_AppRoleLeastPrivilege`. `hack/helm-tests/db-credentials.sh` reads which database credentials each rendered workload gets (D200). With an external database the four addresses are keys of one Secret.
- [ ] `audit_event` is append-only (`UPDATE`/`DELETE`/`TRUNCATE` revoked from runtime roles).
  Tests: `internal/store/audit_test.go` `TestAuditLog_RecordsMutationsAndIsAppendOnly`.

## 3. Supply Chain, WASM Sandbox & Egress
- [ ] Release container images are signed keyless with Cosign, with attached CycloneDX/SPDX SBOM and SLSA provenance (CI `publish` job).
  Tests: the CI job "Verify the published image" (`hack/verify-image.sh`, D220) checks each image after it is published, without a login. The same command checks any published image by hand.
- [ ] WASM parser modules are verified by SHA-256 digest (`RAMPART_WASM_DIGESTS`) and optional Cosign ECDSA/Ed25519 detached `.sig` (`RAMPART_WASM_PUBKEY`, A18).
  Tests: `internal/wasmstore/signature_test.go`. The module images are cosign keyless-signed by their repositories' CI; `hack/verify-module-signatures.sh` verifies every pinned digest against that exact identity in CI (D185).
- [ ] Air-gapped profile (`values-airgap.yaml`) enforces `networkPolicy.enabled=true`, `allowHttpsEgress=false`, `feeds.egress=deny`, and `policies.compliance.logos=false` (H12).
  Tests: `hack/helm-tests/networkpolicy.sh` (rendered rules) and the CI job `airgap`, `hack/e2e/airgap.sh`, on kind (D196).
- [ ] Outbound HTTP clients (connectors, webhooks, feeds, package registries) enforce SSRF private-IP blocking unless explicitly allowlisted by platform admin.
  Tests: `internal/connectors/ssrf_scope_test.go` (`TestSafeClientScopedAllowlist`, `TestSafeClientHTTPClientForRegistries`), `connectors_test.go`.

## 4. Upgrade, availability, performance
- [ ] An upgrade from the last release tag keeps the data, and a rollback still reconciles (CI job `upgrade`, D179).
- [ ] Three replicas, and the operator fails over (kind e2e, D178); the loss of a node (`ha.yml`, D217).
- [ ] The finding list API meets its p95 budget on 5M findings as `rampart_app` (`perf-slo.yml`, D180).

## 5. Zero Open Critical/High Findings Gate (v1.0 Exit Criterion)
- [ ] Run Rampart's own CI gate (`rampart gate --fail-on=high`) against our own tenant before tagging `v1.0.0`.
- [ ] Confirm `0` open `critical` and `0` open `high` findings (unaccepted) on `main`.
- [ ] Verify `docs/runbooks/disaster-recovery.md` CNPG backup & PITR drill completed cleanly on staging.
  The same drill runs in CI on kind (`hack/e2e/backup-drill.sh`, D183); staging still needs its own run against the real bucket.
