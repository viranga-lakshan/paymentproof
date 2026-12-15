# Security model

## Assets & threats

| Asset | Main threats | Controls |
|---|---|---|
| Customer assessment data | Cross-tenant access, IDOR | Membership-checked org context, `organizationId` on every query, 404 for foreign IDs, tests |
| Accounts | Credential stuffing, brute force, session theft | argon2id, lockout, rate limits, HttpOnly/SameSite cookies, MFA, session rotation |
| Scanner egress | SSRF into internal/cloud networks, scope escape | `safeFetch` pinned-lookup policy, per-hop redirect validation, scope/exclude rules |
| Authorization evidence | Tampering or repudiation | SHA-256 attested authorization records, append-only audit log |
| Secrets (MFA seeds, provider creds) | Disclosure | AES-256-GCM with per-record AAD; key only in the environment |

## Controls in place (Phases 1–2)

**Authentication**
* argon2id (19 MiB, t=2, p=1) via `@node-rs/argon2`.
* Generic error for an unknown account and for a wrong password, with a dummy hash computed for unknown accounts so timing does not reveal which.
* 5 failures → 15-minute lock. Failed MFA codes count toward the lock.
* Sessions: 256-bit random token in an `HttpOnly`, `SameSite=Lax` cookie (`__Host-` prefixed and `Secure` in production). The database stores only its SHA-256. Absolute TTL plus idle timeout; server-side revocation.
* MFA: RFC 6238 TOTP (verified against the RFC 4226 test vectors). The seed is encrypted at rest, codes cannot be replayed (the last used time-step is stored), the session token is rotated after MFA, and other sessions are revoked when MFA is enabled.

**Authorization**
* RBAC from DB-backed role → permission mappings (seeded from `ROLE_DEFINITIONS`).
* MFA is required for privileged actions: target approval, assessment approval and team management.
* At least one owner must remain; only owners can grant or revoke the owner role.

**Web**
* CSRF: signed double-submit token (HMAC) plus an Origin check on every state-changing request.
* `helmet`: the API sends `default-src 'none'`, `frame-ancestors 'none'`, HSTS in production, and `Cache-Control: no-store`. The dashboard sends CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy` and `Permissions-Policy`.
* JSON body limit of 100 kB, request and headers timeouts.
* Zod validation of every body and query. React escapes all rendered output.

**Logging & privacy**
* pino with redaction of auth headers, cookies and password/token fields.
* Audit log metadata passes through `redactObject` (PANs via Luhn, bearer tokens, Stripe-style keys, JWTs and sensitive keys).
* Client IPs are stored only as a keyed HMAC (`ipHash`) and are not exposed by the API.
* No card data is stored anywhere. Cookie inspection (Phase 3) records attribute flags only.

**Data integrity**
* Transactions wrap multi-row state changes. Conditional updates guard state transitions against races.
* Unique `dedupeKey` per scan job, so starting an assessment is idempotent.

## Verified by tests

* **Unit (41):** SSRF address classes including IPv4-mapped and obfuscated literals, scope and wildcard rules, IDN, redirects that escape scope, body truncation, TOTP vectors and replay, AES-GCM tamper/AAD, redaction.
* **Integration (34):**
  * auth: hashing, generic errors, lockout, logout revocation;
  * CSRF: missing, forged and cross-origin tokens;
  * MFA: enrolment, login challenge, replay rejection, session revocation;
  * tenancy: 404s on cross-tenant reads, writes and org-header spoofing;
  * RBAC and MFA gating;
  * target registration rules;
  * HTTP and DNS verification, including the redirect-escape case;
  * approval rules;
  * assessment scope, method, window and production rules, lifecycle, suspension and expiry.
* **Mutation check:** temporarily disabling the tenant membership check, or the redirect re-validation, makes the corresponding tests fail.

## Known issues / accepted risks

| Item | Status |
|---|---|
| `npm audit` reports 4 **high** advisories in `effect` (ReDoS), reached through Prisma 6's CLI config loader (`@prisma/config`). It runs at CLI/migration time on trusted input and is not reachable from requests. | Accepted short-term; resolve by moving to Prisma 7 in Phase 8. CI audit step is non-blocking until then. |
| Rate limits use an in-memory store (per instance). | Phase 8: Redis store. |
| Dashboard CSP allows `'unsafe-inline'` scripts (Next.js bootstrap). | Phase 8: nonce-based CSP via `proxy.ts`. |
| No email verification or password reset (no mail service yet). | Phase 7. |
| No ESLint configured; type checking is strict. | Phase 8. |
| Self-approval of assessments is allowed for single-person orgs; it is flagged in the audit log (`selfApproved`). | Optional four-eyes policy in Phase 7. |
