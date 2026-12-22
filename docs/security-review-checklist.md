# Rampart v1.0 External Security Review & Exit Gate Checklist (Phase 4)

Use this checklist for the pre-v1.0 external security review and final release sign-off.

## 1. Authentication & Session Security
- [ ] OIDC PKCE + state + nonce verified on `/auth/oidc/{idp}/callback`.
- [ ] SAML 2.0: the **Assertion's XML signature is verified** against the certificates in the IdP metadata, and a signed Response around an unsigned Assertion is refused; SHA-1 is refused; Destination, Recipient, `InResponseTo`, `NotBefore`/`NotOnOrAfter` (60 s skew) and `AudienceRestriction` are enforced; assertion ids are recorded once (`saml_assertion_seen`); IdP-initiated and `SAMLart` are refused; addresses come from `server.publicUrl` only (`internal/auth/saml.go`, D172).
- [ ] Break-glass local admin login enforces JSON-only `Content-Type`, Argon2id password hashing, and rate limiting/lockout.
- [ ] Session cookies carry `HttpOnly`, `Secure`, `SameSite=Lax`, and CSRF token enforcement on mutating endpoints.

## 2. Multi-Tenancy & Database Isolation
- [ ] Every tenant-scoped table enforces `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` (`rampart_app` cannot read cross-tenant rows).
- [ ] Runtime credentials (`rampart_app`), system credentials (`rampart_system`), and migration credentials (`rampart_owner`) are strictly separated in Secrets.
- [ ] `audit_event` is append-only (`UPDATE`/`DELETE`/`TRUNCATE` revoked from runtime roles).

## 3. Supply Chain, WASM Sandbox & Egress
- [ ] Release container images are signed keyless with Cosign, with attached CycloneDX/SPDX SBOM and SLSA provenance (CI `publish` job).
- [ ] WASM parser modules are verified by SHA-256 digest (`RAMPART_WASM_DIGESTS`) and optional Cosign ECDSA/Ed25519 detached `.sig` (`RAMPART_WASM_PUBKEY`, A18).
- [ ] Air-gapped profile (`values-airgap.yaml`) enforces `networkPolicy.enabled=true`, `allowHttpsEgress=false`, `feeds.egress=deny`, and `policies.compliance.logos=false` (H12).
- [ ] Outbound HTTP clients (connectors, webhooks, feeds) enforce SSRF private-IP blocking unless explicitly allowlisted by platform admin.

## 4. Zero Open Critical/High Findings Gate (v1.0 Exit Criterion)
- [ ] Run Rampart's own CI gate (`rampart gate --fail-on=high`) against our own tenant before tagging `v1.0.0`.
- [ ] Confirm `0` open `critical` and `0` open `high` findings (unaccepted) on `main`.
- [ ] Verify `docs/runbooks/disaster-recovery.md` CNPG backup & PITR drill completed cleanly on staging.
