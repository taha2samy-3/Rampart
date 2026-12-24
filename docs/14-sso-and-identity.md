# 14 — SSO and identity

> Corrections from the design review are in [16-implementation-decisions.md](16-implementation-decisions.md) D8 (global users, tenant switching, Phase 1 scope, CLI device login) and D27 (domain claims need approval, subjects qualified by identity provider, tenant allow-list for shared providers, revocation bound).

![SSO flow](images/sso-flow.svg)

## 1. What is supported

| Kind | Protocol | Status | Notes |
|---|---|---|---|
| Human login | **OpenID Connect** (Authorization Code + PKCE) | P0 | primary path |
| Human login | **SAML 2.0** (SP-initiated; IdP-initiated optional, off by default) | P1 | for IdPs or organisations without OIDC |
| Provisioning | **SCIM 2.0** (Users, Groups) | P2, built (D235) | create, update, deactivate, group membership |
| CLI login | OAuth 2.0 Device Authorization Grant (RFC 8628), fallback loopback redirect with PKCE | P0 (Phase 2, D8, D54) | `rampart login` |
| CI pipelines | **OIDC workload federation** (GitHub Actions, GitLab CI, Azure DevOps, CircleCI, Buildkite) | P1 | no stored secret in CI |
| In-cluster callers | Kubernetes ServiceAccount projected tokens, verified against the issuing cluster's OIDC JWKS | P1 | for `ScheduledScan` jobs and sidecars |
| Automation | API tokens (scoped, expiring, hashed) | P0 | |
| AI assistants (MCP clients) | OAuth 2.1 authorization code with PKCE. Rampart gives the tokens, and whoever is signed in agrees | P2, built (D242) | off by default |
| First administrator and break-glass | one local admin per tenant, bootstrap secret, switches itself off once an IdP is configured unless `keepEnabled` | P0, built | audited, alerting on use. See section 11 |

Identity providers verified by conformance tests or documented setup guides: Okta, Microsoft Entra ID, Google Workspace, Keycloak, Auth0, Ping Identity, OneLogin, JumpCloud, GitLab, Authentik, Zitadel, Dex. GitHub (OAuth without OIDC ID tokens) and LDAP/Active Directory are supported through Dex or Keycloak as a broker; we do not implement LDAP binds ourselves.

Multi-factor authentication, password policy and device posture belong to the IdP. Rampart can require recent authentication (`max_age`) and specific `acr` values for sensitive actions.

## 2. Architecture: backend-for-frontend, no tokens in the browser

`query-api` is the OIDC relying party and SAML service provider. The SPA only ever holds a session cookie.

1. Browser requests `/auth/login?return_to=/t/acme/findings`. `query-api` selects the IdP (§4), creates `state`, `nonce`, PKCE verifier, stores them in a short-lived, encrypted, `__Host-` prefixed cookie, and redirects to the IdP authorization endpoint with `scope=openid profile email groups offline_access` (configurable).
2. IdP authenticates the user (and MFA) and redirects to `/auth/oidc/<idp>/callback?code=…&state=…`.
3. `query-api` checks `state`, exchanges the code with the PKCE verifier (and client secret or `private_key_jwt`), validates the ID token: signature against cached JWKS, `iss`, `aud`, `exp`, `nonce`, optional `hd`/tenant claim.
4. Claims are mapped (§3). The user is created or updated (just-in-time provisioning), team memberships are reconciled from the groups claim, and a session row is written.
5. Response sets `__Host-rampart_session=<opaque 256-bit id>`; `HttpOnly; Secure; SameSite=Lax; Path=/`. Redirect to `return_to` (validated against same-origin paths only).
6. Each API request loads the session (in-process LRU cache, backed by Postgres; Valkey when enabled), sets the tenant, evaluates RBAC.

Session rules:

| Setting | Default |
|---|---|
| Idle timeout | 8 h |
| Absolute lifetime | 24 h |
| Re-validation with IdP | Designed, not built: `session.revalidateInterval` is refused (D227). A shorter `absoluteTimeout` makes people sign in at the provider again |
| Concurrent sessions | unlimited; listable and revocable per user |
| Refresh token storage | server side only, envelope-encrypted |
| CSRF | `SameSite=Lax` + `X-CSRF-Token` header on mutating requests, token bound to the session |

A provider can set `session.idleTimeout` and `session.absoluteTimeout`, at least `5m` each. They only shorten the limits of the server (`auth.session.*`). Changing tenant keeps the end of the session.

Logout (D199). It applies to sessions made by an `IdentityProvider` or a `ClusterIdentityProvider`. A session from the static `auth.oidc` configuration ends in Rampart only.
- `POST /auth/logout` always ends Rampart's session. It answers 204, or 200 with `{"redirectTo": "<url>"}` when the provider has a logout of its own, and the browser goes there:
  - OIDC: the provider's `end_session_endpoint` with `id_token_hint`, `client_id` and `post_logout_redirect_uri`. Register `<server.publicUrl>/` at the provider as a post-logout redirect URI.
  - SAML: a signed LogoutRequest to the IdP's HTTP-Redirect logout service. It needs `saml.spKeyPairRef`.
- OIDC Back-Channel Logout: `POST /auth/oidc/<idp>/backchannel-logout`, for a provider with `oidc.backchannelLogout: true`. It ends sessions by `sid`, `sub` or both.
- SAML Single Logout started by the IdP: `/auth/saml/<idp>/slo`, by HTTP-Redirect or HTTP-POST. The request must be signed.
- A tenant's own provider has `?tenant=<slug>` in both addresses. A `ClusterIdentityProvider` has none.

`ingest-gateway` has no browser flows. It only validates machine credentials.

## 3. Claim and attribute mapping

| Rampart field | OIDC default | SAML default | Configurable |
|---|---|---|---|
| Subject (stable id) | `iss` + `sub` | `NameID` (persistent) | yes |
| Email | `email` (requires `email_verified` unless disabled) | `email` / `http://schemas.xmlsoap.org/.../emailaddress` | yes |
| Display name | `name` | `displayName` | yes |
| Groups | `groups` | `groups` / `memberOf` | claim name, regex filter, prefix strip |
| Tenant | from login URL or IdP binding; optional claim `rampart_tenant` | same | yes |

A person who signs in through a tenant's own `IdentityProvider` belongs to that tenant only: the subject counts inside the tenant, whatever issuer or entity id the provider gives (D212). People of a `ClusterIdentityProvider` or of `auth.oidc` are the same person in every tenant they belong to, and can switch between them.

Roles are never taken from the IdP directly; an `AccessBinding` with `subjects: [{kind: Group, name: payments-devs}]` grants a role on a scope. This keeps authorization auditable in one place and GitOps-managed.

The groups are read at the sign-in and kept with the session, so a change in the provider counts from the next sign-in. Groups that the provider pushes with SCIM count at once, also in sessions that are open (§6). API tokens and the CLI have no groups (D213).

Entra ID specifics: when a user is in more than 200 groups the token carries a `_claim_sources` overage pointer instead of `groups`. The connector then calls Microsoft Graph `getMemberObjects` with the configured application credentials. Group ids are GUIDs; an optional display-name lookup is cached.

Just-in-time provisioning creates the user on first login, with the role that the bindings or the default role of the server configuration give. Without one the person is not let in. An `AccessBinding` raises the role of someone who is in the tenant; it does not admit someone who is not (D213). `allowedDomains` and `requireGroup` restrict who may log in at all.

What a provider's settings do at each sign-in, OIDC or SAML (D227):

| Setting | Effect |
|---|---|
| `login.emailDomains` | Only people of these domains sign in. In an `IdentityProvider`, each domain first needs the approval of a platform admin (section 4) |
| `login.allowedDomains` | Only people with an email address in one of these domains sign in. A subdomain is another domain |
| `login.requireGroup` | Only people in this group sign in. The name is the one the provider sends |
| `provisioning.jit` | `false`: only people who are members of the tenant already sign in. Absent is `true` |
| `provisioning.groupFilter` | A regular expression. Only the groups it matches give roles |
| `provisioning.stripGroupPrefix` | Removed from those group names. Bindings use the name without it |
| `provisioning.scim.tokenSecretRef` | Lets the provider manage people and groups by itself (§6). The key of a Secret with a token of at least 32 characters |
| `oidc.requireEmailVerified` | Absent is `true`: an address the provider does not mark as verified is refused. Set `false` for a provider that does not send `email_verified` and whose addresses you trust |
| `oidc.acrValues` | Sent to the provider, and the ID token's `acr` must be one of them |
| `oidc.claims`, `saml.attributes` | The names of the claims that hold the email address, the name and the groups |

A setting that Rampart cannot apply makes the resource `Ready=False` with the reason: another `pkce` than `S256`, a filter that is not a regular expression, a domain that is not a domain name, a timeout under `5m`, and `revalidateInterval`.

## 4. Multiple IdPs and tenant discovery

- A platform may have `ClusterIdentityProvider`s (shared) and each tenant may have its own `IdentityProvider`s.
- Login entry points: `/t/<tenant>/login` (tenant known → its IdPs), or `/login` with an email field that maps the domain to an IdP ("home realm discovery"). A single IdP skips the chooser.
- **Approving a domain.** A tenant writes its own `IdentityProvider`, so it could claim any domain. Each domain of `login.emailDomains` waits in `status.domains` with `approved: false`, and the condition `DomainsApproved` names it. A platform admin sets it to `true` with `kubectl edit identityprovider <name> -n <namespace> --subresource=status`. This needs a right on `identityproviders/status`: do not give it to tenants. Without the operator, use `rampart admin approve-domain --tenant <slug> --provider <name> --domain <domain>`. A `ClusterIdentityProvider` needs no approval.
- A user identity is `(issuer, subject)`. The same person arriving from two IdPs is two users unless an admin links them.
- Platform admins authenticate through a `ClusterIdentityProvider` bound to the platform-admin role.

## 5. SAML details

- Implemented in-process (`crewjam/saml`), endpoints `/auth/saml/<idp>/metadata`, `/acs` (D172) and `/slo` (D199). For a tenant's own provider, read the metadata with `?tenant=<slug>`: the logout address and the certificate are published only then.
- Requirements: signed assertions (response signature alone is not enough), `AudienceRestriction` match, `NotBefore`/`NotOnOrAfter` with 60 s skew, `InResponseTo` tracking for SP-initiated flows, replay cache for assertion ids, SHA-256 or stronger.
- IdP metadata by URL (refreshed daily) or inline XML. Signing certificate rollover supported through multiple certificates in metadata.
- Encrypted assertions are optional. They need the SP key pair, a `kubernetes.io/tls` Secret named by `saml.spKeyPairRef` (D198), and the assertion inside must still be signed. With a key pair, AuthnRequests and logout messages are signed with RSA-SHA256. Without one, nothing is signed and an encrypted assertion is refused (D199).
- IdP-initiated sign-in is not built, and `allowIdPInitiated: true` is refused.
- After assertion validation the flow joins step 4 of §2.

## 6. SCIM 2.0

The identity provider creates, changes and switches off people, and keeps its groups, without anybody signing in (D235).

**Connecting a provider**

1. Make a token of at least 32 characters, for example with `openssl rand -hex 32`, and put it in a Secret in the namespace of the `IdentityProvider`. For a `ClusterIdentityProvider` the Secret is in Rampart's namespace, and `operator.clusterIdentityProviderSecrets` of the chart has to list it.
2. Name it in `provisioning.scim.tokenSecretRef`. The resource is not `Ready` while the token cannot be read or is shorter (`SCIMTokenTooShort`).
3. At the provider, enter the address `https://<server>/scim/v2/<tenant>/<name of the resource>` and the token. The page "Identity providers" has the address to copy.
4. In Okta, use "HTTP Header" with a bearer token, `userName` as the unique identifier, and turn on creating, updating and deactivating users and pushing groups. In Entra ID, use the address as the "Tenant URL".

To change the token, change the Secret and then the provider. In between, its requests are refused, and providers try again.

**What it does**

- **Somebody who was sent may sign in**, as a viewer at least, also with `jit: false`. With `jit: false` nobody else may: this is how to let in only the people who are assigned in the provider.
- **`active: false` ends everything at once:** the sessions, the tokens that the command line got for them, and the membership of the tenant. The next sign-in is refused with the reason. `DELETE` does the same, and they stay refused until the provider sends them again. An API token that they made for a program stays: it belongs to the tenant.
- **A group is what was pushed.** For a group that the provider pushed, the members it sent count and not the groups claim of the sign-in. A group that it does not push still comes from the claim. A change of a group reaches open sessions at once. `groupFilter` and `stripGroupPrefix` hold for both.
- **Who is who.** Somebody at the sign-in is matched with what was sent by the person they were matched with before, then by `externalId` or `userName` equal to the subject, then by the e-mail address. Somebody who signed in before SCIM was connected is found in the same way when they are sent.
- **Each provider sees only what it sent**, in this tenant.
- Taking `scim` out of the resource closes the address. What was sent is kept, and not used.

**The protocol** (RFC 7643, RFC 7644)

| | |
|---|---|
| Users | `userName`, `externalId`, `displayName`, `name`, `emails`, `active`. Other attributes are accepted and not kept, a password among them |
| Groups | `displayName`, `externalId`, `members`: users only |
| Requests | `GET`, `POST`, `PUT`, `PATCH`, `DELETE`; `ServiceProviderConfig`, `Schemas`, `ResourceTypes` |
| `filter` | `eq`, joined with `and`, on `id`, `externalId`, `displayName`; for users `userName`, `active`, `emails`; for groups `members`. Anything else is refused with `invalidFilter` |
| Pages | `startIndex` and `count`, at most 200 in one page; `attributes`, `excludedAttributes` |
| `PUT` | What it leaves out stays as it is; `null` or `[]` empties it |
| Not there | bulk requests, sorting, ETags, groups in groups, `POST /.search`, `/Me` |

Every change is in the audit log as `scim:<provider>`, and requests are limited for each address like those of the API. The tests send what the documentation of Okta and Entra ID shows. It has not been run against either service yet.

## 7. Configuration (CRD)

```yaml
apiVersion: rampart.aspm.dev/v1alpha1
kind: IdentityProvider
metadata: {name: okta, namespace: team-payments}     # tenant namespace; ClusterIdentityProvider for platform-wide
spec:
  displayName: Okta
  type: oidc                                         # oidc | saml
  oidc:
    issuer: https://acme.okta.com/oauth2/default     # discovery at /.well-known/openid-configuration
    clientId: 0oa1234567
    clientSecretRef: {name: okta-oidc, key: clientSecret}   # or clientAuth: privateKeyJwt + keyRef
    scopes: [openid, profile, email, groups, offline_access]
    claims: {email: email, name: name, groups: groups}
    requireEmailVerified: true
    pkce: S256
    acrValues: []                                    # for example [mfa]: the ID token's acr must be one of them
    backchannelLogout: true
  login:
    emailDomains: [acme.com]                         # each waits for a platform admin (section 4)
    allowedDomains: [acme.com]
    requireGroup: ""                                 # optional gate
  provisioning:
    jit: true
    groupFilter: "^rampart-.*"
    stripGroupPrefix: "rampart-"
    scim: {tokenSecretRef: {name: okta-scim, key: token}}   # the provider manages people and groups (section 6)
  session: {idleTimeout: 4h, absoluteTimeout: 12h}   # they only shorten the limits of the server
status:
  conditions:
    - {type: Ready, status: "True", reason: DiscoveryOK}
  redirectURI: https://rampart.example.com/auth/oidc/okta/callback
  jwksLastFetched: "2026-11-11T08:00:00Z"
  logins24h: 143
```

SAML variant: `spec.type: saml` with `saml: {metadataURL | metadataXML, entityID, nameIDFormat, attributes{email,name,groups}, allowIdPInitiated: false, spKeyPairRef}`; status exposes `acsURL` and `spMetadataURL`.

The operator validates discovery or metadata and reports `Ready=False` with the reason (unreachable issuer, bad secret reference, clock skew). Secrets stay in Kubernetes Secrets; External Secrets Operator can supply them.

## 8. Machine identity

![CI federation](images/ci-federation.svg)

The exchange and the token's binding to its run are D72, D80 and D81 in [16](16-implementation-decisions.md); the paragraph below is the first design, which the exchange endpoint replaced (D22).

**CI OIDC federation (preferred for pipelines).** The pipeline requests an ID token from its CI provider and sends it as `Authorization: Bearer` to `/ingest/v1`. A `ScanSource` declares what it trusts:

```yaml
spec:
  type: ci
  trust:
    - issuer: https://token.actions.githubusercontent.com
      audience: "rampart:rampart.example.com:acme"   # host and tenant, so a token cannot be replayed elsewhere
      claims:
        repository_owner_id: "1234567"       # immutable ids, not names
        repository_id: ["7654321", "7654322"]
        ref: "refs/heads/*"
    - issuer: https://gitlab.example.com
      audience: "rampart:rampart.example.com:acme"
      claims: {namespace_id: "42", ref_protected: "true"}
```

The gateway verifies signature (JWKS cached per issuer), `aud`, expiry, and claim patterns, then derives upload context (repository, ref, commit, run URL) from the token itself, so a pipeline cannot upload results under another repository's name. The CI token is exchanged once for a 15-minute ingest token; see [16-implementation-decisions.md](16-implementation-decisions.md) D22 for the tenant-in-path rule, replay protection and the mass-close guard.

**API tokens.** Format `rpt_<8-char prefix>_<secret>`; only a SHA-256 hash is stored; scopes `ingest`, `read`, `triage`, `admin`; bound to a source, a user or a service account; mandatory expiry (max set per tenant); last-used tracking; revocation is immediate (cache TTL 30 s).

**Kubernetes.** Pods present a projected ServiceAccount token with the tenant-specific audience; the gateway verifies it against the issuing cluster's OIDC discovery and JWKS, and the source lists allowed `namespace/serviceaccount` pairs. No Kubernetes API access is needed by the gateway.

**Service-to-service.** Targets do not call each other over HTTP in the base design. Where they will, they use short-lived internally signed JWTs; a mesh can add mTLS. The MCP endpoint is a part of `query-api` and calls the API within the process.

**AI assistants** (D242). With `mcp.enabled`, an assistant that is given `https://<host>/mcp` finds its way by itself:

1. It is refused with 401, and the answer names `/.well-known/oauth-protected-resource/mcp` (RFC 9728), which names Rampart as the authorization server.
2. It registers at `/oauth/register`, or names itself by the URL of a document that says who it is. Nothing is stored for either.
3. It opens `/oauth/authorize` in the browser. Whoever is not signed in signs in first, in the way the tenant has. The page says who asks, where it goes back to and for how long, and asks whether it may change findings too. The box is not ticked.
4. It exchanges the code for a token (`rpm_`, one hour) and a refresh token (`rpr_`, changed at each use), with PKCE.

The connection holds the person and not a role: their role, their groups and their membership are looked up at every request. It ends after 30 days, when it is disconnected under Administration, when the person leaves the tenant or is switched off by SCIM, and when the password of the local administrator changes. A code or a refresh token that comes a second time ends it too, because one of the two had stolen it.

A token of an assistant opens `/mcp` and nothing else, and an API token or a session does not open `/mcp`.

## 9. Authorization recap

Authentication yields a principal: user, token, CI workload or service account. Authorization is roles × scopes from [07-enterprise.md](07-enterprise.md) §2: `viewer`, `triager`, `maintainer`, `owner`, `admin`, `platform-admin`, each bound at tenant, hierarchy node or application scope through `AccessBinding` and `ClusterAccessBinding` resources or bindings made in the UI (D213). A tenant adds roles of its own with `CustomRole` resources (D234). Decisions are evaluated per request, cached for the request, and every denied mutation is written to the audit log.

## 10. Security checklist

- PKCE on every authorization code flow; `state` and `nonce` verified; redirect URIs exact-match.
- ID token signature algorithms allow-listed (RS256, ES256, PS256); `none` and HS* rejected.
- JWKS cached with rotation on unknown `kid`, bounded refetch rate.
- `return_to` restricted to same-origin relative paths.
- Session id rotated at login and at privilege change.
- Cookies use the `__Host-` prefix; no domain-wide cookies.
- Login, token, SCIM and callback endpoints rate limited per IP and per account. (Built for local sign-in: 10 attempts per address per minute and a lock after 5 wrong passwords; OIDC callbacks are protected by `state`.)
- All authentication events in the audit log: login success and failure (with reason), logout, session revocation, token create and revoke, SCIM changes, break-glass use.
- Clock skew tolerance 60 s; the operator reports skew against the IdP `Date` header.

## 11. The first administrator (break-glass)

Single sign-on needs an identity provider, and a fresh installation has none. Like Argo CD's initial admin, Rampart creates one local administrator at first start so that someone can sign in, configure the provider, and hand out roles. It is not a user directory.

- **Created once.** On first start, if `auth.bootstrapAdmin.passwordFile` is set, the account is created in the tenant `auth.bootstrapAdmin.tenant` (default `default`) with the username `auth.bootstrapAdmin.username` (default `admin`) and the role `admin`. The password is read from that file. If the file does not exist, a random 24-character password is generated into it (mode 0600, created exclusively). Helm and Compose generate it into a Secret or `.env` instead. An existing account is never touched on later starts.
- **Never logged.** The password appears nowhere in logs, status or events. The hash is argon2id (64 MiB, 3 passes, 2 lanes, random 16-byte salt), stored as a PHC string.
- **Off when single sign-on is on.** Password sign-in is refused (`403`) once `auth.oidc.issuer` is set, unless `auth.bootstrapAdmin.keepEnabled=true`. `GET /api/v1/ui-config` lists the `password` method only when it is usable, and the UI offers it below the single sign-on button as a secondary action.
- **One endpoint.** `POST /auth/local/login` takes JSON `{tenant?, username, password}` and answers `204` with the session cookie. It accepts only `application/json` (a cross-site form cannot send it), caps the body at 4 KiB and the password at 1024 characters, and answers `401` with the same body for a wrong password and for an unknown user, doing the same amount of work in both cases.
- **Guessing is slowed twice.** 10 attempts per client address per minute (`429` with `Retry-After`), and a lock in the database after 5 consecutive wrong passwords for 15 minutes. The counter is updated in one SQL statement, so simultaneous guesses cannot slip past it, and a locked account refuses even the right password. A success resets the counter.
- **Audited and visible.** Every attempt writes `audit_event` rows (`local_login_success`, `local_login_failed` with the reason, `local_login_locked`) with the address and the request id. A successful sign-in and a lock are also logged at WARN, so the "alerting on use" of section 1 is a log or metric rule (`rampart_auth_logins_total{method="local",result=...}`).
- **Recovery.** `rampart admin set-password [--tenant] [--username]` reads the new password from standard input or `--password-file` (never from the command line, which would show in process listings), connects as `rampart_system`, replaces the hash, clears any lock, and ends every session of the account. It works when nobody can sign in. Minimum length is 12 characters.
- **Removing it.** Delete the person's membership in the tenant or disable the person: the session lookup joins both, so the account stops working immediately. Deleting the Secret alone does not remove an account that already exists.
- **What it is not.** There are no other local users, no self-service password change, no password reset by e-mail and no MFA in Rampart. Those belong to the identity provider (section 1). For a small installation without a corporate provider, run Dex with `staticPasswords` (the Compose quick start does) or Keycloak.
