# Architecture

## Overview

```
 Browser ──► Next.js dashboard (:3000) ──/api/* rewrite──► Express API (:4000) ──► PostgreSQL
                │  same-origin, HttpOnly session cookie          │
                │                                                ├──► DNS / HTTP (domain verification, via SSRF guard)
                │                                                └──► Redis + BullMQ ──► scanner / report workers   (Phase 3+)
```

* **Same-origin proxy.** The dashboard rewrites `/api/*` to the API. Session cookies stay first-party and `HttpOnly`, and no CORS is configured. Nothing in the browser can read the session token.
* **The API is the only component that touches the database.** The dashboard never imports Prisma.
* **Public website scans** run independently of target registration and website-owner verification. The user supplies a public URL; `safeFetch` enforces public-address, port, response-size, timeout and redirect policies. Results are stored under the signed-in user's organization.
* **Manual deep-scan requests** are stored in `DeepScanRequest`. A company submits the URL/scope/modules and emails its permission documents; a platform administrator reviews them and grants a time-limited, host-scoped approval. This is separate from the passive public scanner.
* **Legacy deep assessments** still use the target verification and assessment authorization workflow. The new request-review workflow gates a bounded SQLi engine for discovered public GET query parameters. Authenticated API/backend testing and other active modules remain pending.
* **Long-running work runs in workers, never in HTTP handlers.** Starting an assessment only creates `ScanJob` rows (`QUEUED`, deduplicated by `assessmentId:method`). The Phase 3 workers will claim them via BullMQ.

## Logical services → code

| Service (spec §5) | Location | Phase |
|---|---|---|
| Web dashboard | `apps/dashboard` | 1 ✔ |
| Authentication & authorization | `apps/api/src/modules/auth`, `middleware/auth.ts`, `lib/rbac.ts` | 1 ✔ |
| Organization & customer management | `modules/organizations` | 1 ✔ |
| Target authorization service | `modules/targets` (verification, approval, authorization records) — deep assessments only | 2 ✔ |
| Public website scanner | `modules/public-scan` (read-only live URL scan, no target-owner verification) | Baseline implemented |
| Manual deep-scan review | `modules/deep-scan-requests` + `DeepScanRequest` | Request, review queue and scoped approval implemented; bounded GET-parameter SQLi engine implemented; other active engines pending |
| Assessment scope & lifecycle | `modules/assessments` | 2 ✔ |
| Audit logging | `lib/audit.ts`, `modules/audit` | 1 ✔ |
| Network egress policy (SSRF) | `packages/security-utils` | 1 ✔ |
| Reconnaissance / website scanner / checkout / JS analyzer / provider detection | `engines/*` + `workers/scanner-worker` | 3 |
| Payment research lab (demo store, mock gateway, mock warehouse) | `research-lab/*` | 4 |
| Webhook validator, payment logic, reconciliation, fulfilment tester, API security | `engines/*` | 5 |
| Evidence collector, risk engine, report generation | `engines/evidence-collector`, `engines/risk-engine`, `workers/report-worker`, `packages/reporting` | 6 |
| Notification service, privacy & retention | `workers/notification-worker`, API modules | 6–7 |

Folders for later phases are created as those phases land; empty placeholders are intentionally not committed.

## Request pipeline (API)

`requestContext` (request ID, hashed IP) → `helmet` → `/health/*` → global rate limit → JSON body (100 kB cap) → cookies → **CSRF** (signed double-submit + Origin check) → **session load** → router.

Per-route guards are composed explicitly:

```ts
targetsRouter.post('/:id/approve', requirePermission('target.approve'), requireMfa, handler)
```

* `requireAuth()`: a valid session that is not waiting on its MFA step.
* `requireOrg`: resolves `X-Organization-Id` (or `:orgId`) and verifies membership. A non-member gets **404**, so organization IDs cannot be probed.
* `requirePermission(...)`: RBAC from DB-backed role → permission mappings, cached for 60 s.
* `requireMfa`: privileged actions need an MFA-enrolled account and an MFA-verified session.

Every tenant query filters on `organizationId` taken from `req.ctx.org`, never from client input. Records are loaded with `findFirst({ where: { id, organizationId } })`, so another tenant's ID produces the same 404 as a nonexistent one.

## Target & assessment state machines

```
Target:  PENDING_VERIFICATION ─verify start─► VERIFICATION_REQUIRED ─check ok─► VERIFIED
         VERIFIED ─approve(PASSIVE)─► APPROVED_PASSIVE ─approve(DEEP)─► APPROVED_DEEP
         any verified state ─verification lapses─► EXPIRED (lazy, on read)
         any ─suspend─► SUSPENDED (revokes authorizations, cancels active assessments) ─reinstate─► VERIFIED | VERIFICATION_REQUIRED

Assessment: PENDING_APPROVAL ─approve (MFA)─► APPROVED ─start (window open)─► RUNNING ─► COMPLETED | FAILED
            PENDING_APPROVAL | APPROVED | RUNNING ─cancel─► CANCELLED
            … ─expiresAt passed─► EXPIRED (lazy; queued/running jobs cancelled)
```

State-changing transitions use conditional `updateMany(where: { id, status })` inside transactions, so concurrent approve/start/cancel requests cannot double-apply.

## Implementation plan

The phases follow spec §27, and each ends with typecheck, tests and a run of the application.

1. **Foundation (done).** Workspace, Prisma schema for all 23 models, sessions + argon2id + TOTP MFA + lockout, organizations, RBAC, audit log, dashboard shell, overview from live aggregates.
2. **Target management (done).** IDN-aware registration, scope rules, DNS TXT and well-known verification through the SSRF guard, MFA-gated approvals with SHA-256 attested authorization records, assessments with scope, method, window and rate validation, approval, start/cancel, lazy expiry.
3. **Website scanner.**
   * Redis + BullMQ queue and a `scanner-worker` process that claims `ScanJob`s.
   * Per-assessment rate limiting and concurrency.
   * Passive modules: availability/redirects, TLS (via `safeFetch` TLS observation), headers, cookie attributes (names and flags only), Playwright-based script inventory and checkout discovery in an isolated browser context with request interception enforcing the same network policy, and the provider registry (seeded).
   * Results become `ScanResult` rows plus `PUBLIC_OBSERVATION` findings with `Confidence` and explicit "requires authorized deep audit" notes.
4. **Research lab.**
   * `research-lab/demo-store` (secure and vulnerable variants behind a fixture flag), `mock-payment-gateway` (success, fail, cancel, invalid signature, duplicate, delayed and amount-mismatch scenarios) and `mock-warehouse` (synthetic shipments only).
   * A test runner for PP-001…PP-012 with expected outcomes per variant.
5. **Payment security engine.**
   * The `PaymentProviderAdapter` interface with Mock, Stripe test-mode and PayHere sandbox adapters (documented test APIs only; live keys rejected).
   * Webhook, amount, idempotency, transaction-binding, state-machine, fulfilment and reconciliation checks.
6. **Evidence & reports.**
   * Redacted evidence with SHA-256 plus a per-assessment hash chain (`previousHash`), retention, and access-controlled export.
   * Risk engine (technical severity, business impact, exploitability and confidence stored separately, CVSS 4.0 vector where applicable).
   * PDF/JSON/CSV reports via the report worker.
7. **SaaS features.** Email invitations, notifications, API keys (hashed, scoped), plan limits.
8. **Hardening.** Redis rate-limit store, nonce-based CSP, ESLint + `typescript-eslint`, dependency policy, SSRF and tenant fuzzing, retention jobs.
9. **Deployment.** Compose stack verification, TLS automation, OpenTelemetry, backups and restore drills.
