# API reference (v1)

Base path: `/api/v1`. JSON in and out. Timestamps are ISO-8601 in UTC.

## Conventions

* **Auth:** session cookie (`pp_session`, or `__Host-pp_session` in production) issued by register/login.
* **CSRF:** every non-GET request needs the `X-CSRF-Token` header equal to the `pp_csrf` cookie. Fetch one with `GET /auth/csrf`.
* **Tenant:** org-scoped resources need `X-Organization-Id: <uuid>`. Non-members receive `404`.
* **Errors:** `{ "error": { "code", "message", "details?", "requestId" } }`. Every response carries `X-Request-Id`.
* **Pagination:** `?page=1&pageSize=20` (max 100) → `{ items, page, pageSize, total }`.

| Status | Codes (examples) |
|---|---|
| 400 | `VALIDATION_FAILED` (with `details[]`), `MFA_INVALID_CODE`, `MALFORMED_JSON` |
| 401 | `UNAUTHENTICATED` |
| 403 | `FORBIDDEN`, `CSRF_INVALID`, `CSRF_ORIGIN_MISMATCH`, `MFA_REQUIRED`, `MFA_PENDING`, `ORG_REQUIRED` |
| 404 | `NOT_FOUND`, `ROUTE_NOT_FOUND` |
| 409 | `EMAIL_IN_USE`, `TARGET_EXISTS`, `ALREADY_MEMBER` |
| 422 | Domain rule violations (see below) |
| 423 | `ACCOUNT_LOCKED` |
| 429 | `RATE_LIMITED` |

## Auth

| Method & path | Body | Notes |
|---|---|---|
| `GET /auth/csrf` | — | `{ csrfToken }` and sets the cookie |
| `POST /auth/register` | `{ name, email, password }` | Password ≥ 12 characters with letters and digits. Signs the user in. |
| `POST /auth/login` | `{ email, password }` | `{ user, mfaRequired }` |
| `POST /auth/mfa/verify` | `{ code }` | Completes an MFA login and rotates the session |
| `POST /auth/logout` | — | 204 |
| `GET /auth/me` | — | User, session MFA state, memberships with permissions |
| `POST /auth/mfa/setup` | — | `{ secret, otpauthUri }` (pending until enabled) |
| `POST /auth/mfa/enable` | `{ code }` | Revokes other sessions |
| `POST /auth/mfa/disable` | `{ code, password }` | |
| `PATCH /users/me` | `{ name?, timezone?, locale? }` | IANA time zones |

## Organizations

| Method & path | Permission | Notes |
|---|---|---|
| `GET /organizations` | auth | The caller's memberships |
| `POST /organizations` | auth | `{ name }` → the caller becomes OWNER; creates a STARTER/TRIALING subscription |
| `GET /organizations/:orgId` | member | Counts, plan, retention |
| `PATCH /organizations/:orgId` | `org.settings.manage` | `{ name?, dataRetentionDays? }` |
| `GET /organizations/:orgId/members` | `team.view` | |
| `POST /organizations/:orgId/members` | `team.manage` + MFA | `{ email, role }` (existing accounts) |
| `PATCH /organizations/:orgId/members/:id` | `team.manage` + MFA | `{ role }`; `LAST_OWNER`, `OWNER_ONLY` |
| `DELETE /organizations/:orgId/members/:id` | `team.manage` + MFA | |

## Targets (`X-Organization-Id` required)

| Method & path | Permission | Notes |
|---|---|---|
| `GET /targets` | `target.view` | `?q&status&environment&page&pageSize` |
| `POST /targets` | `target.create` | See body below |
| `GET /targets/:id` | `target.view` | Includes `verifications[]`, `authorizations[]`, `pendingVerification.instructions` |
| `PATCH /targets/:id` | `target.create` | Business and contact fields only |
| `POST /targets/:id/verify` | `target.verify` | `{ method: "DNS_TXT" \| "HTTP_FILE" }` → instructions |
| `POST /targets/:id/verify/check` | `target.verify` | `{ verified, reason? }`; rate-limited to 10/min |
| `POST /targets/:id/approve` | `target.approve` + MFA | `{ level, authorizerName, authorizerTitle, attestationText, validUntil }` |
| `POST /targets/:id/suspend` | `target.approve` | Revokes authorizations, cancels active assessments |
| `POST /targets/:id/reinstate` | `target.approve` | |

`POST /targets` body:

```json
{
  "url": "https://shop.example.com",
  "businessName": "Example Shop Ltd",
  "environment": "STAGING",
  "websitePlatform": "Next.js",
  "ecommercePlatform": "Custom",
  "paymentProvider": "Stripe",
  "approvedScope": ["shop.example.com", "*.shop.example.com"],
  "ownerAuthorizerName": "Jordan Owner",
  "ownerAuthorizerTitle": "CTO",
  "assessmentContactName": "Sam Contact",
  "assessmentContactEmail": "security@example.com",
  "ownershipAttestation": true
}
```

422 codes:
* registration: `IP_TARGET_NOT_ALLOWED`, `NON_PUBLIC_DOMAIN`, `HTTPS_REQUIRED`, `LAB_MODE_DISABLED`, `LAB_HOST_NOT_ALLOWED`, `INVALID_SCOPE`, `SCOPE_OUTSIDE_DOMAIN`;
* verification and approval: `TARGET_NOT_VERIFIED`, `SCOPE_REQUIRES_DNS_VERIFICATION`, `VERIFICATION_EXPIRED`, `NO_PENDING_VERIFICATION`, `INVALID_WINDOW`.

## Assessments (`X-Organization-Id` required)

| Method & path | Permission | Notes |
|---|---|---|
| `GET /assessments` | `assessment.view` | `?q&status&targetId&page&pageSize` |
| `POST /assessments` | `assessment.create` | See body below |
| `GET /assessments/:id` | `assessment.view` | Scope rules, jobs, authorization record, counts |
| `GET /assessments/:id/status` | `assessment.view` | Status, `progress` %, `jobs[]` |
| `POST /assessments/:id/approve` | `assessment.approve` + MFA | `{ attestationText }` |
| `POST /assessments/:id/start` | `assessment.execute` | Creates one `QUEUED` job per method (idempotent) |
| `POST /assessments/:id/cancel` | `assessment.execute` | Cancels queued and running jobs |

```json
{
  "targetId": "uuid",
  "name": "Q1 checkout review",
  "mode": "PASSIVE",
  "allowedMethods": ["PASSIVE_HTTP", "TLS_INSPECTION", "SECURITY_HEADERS"],
  "includeScope": ["shop.example.com"],
  "excludeScope": ["admin.shop.example.com"],
  "startsAt": "2026-12-15T09:00:00Z",
  "expiresAt": "2026-12-22T09:00:00Z",
  "rateLimitPerMinute": 30,
  "maxConcurrency": 1,
  "notes": "optional"
}
```

422 codes: `TARGET_NOT_APPROVED`, `NO_ACTIVE_AUTHORIZATION`, `METHOD_REQUIRES_DEEP`, `PRODUCTION_STATE_CHANGE_FORBIDDEN`, `RATE_LIMIT_TOO_HIGH`, `SCOPE_OUTSIDE_TARGET`, `INVALID_SCOPE`, `INVALID_WINDOW`, `INVALID_STATE`, `OUTSIDE_WINDOW`, `AUTHORIZATION_REVOKED`.

## Audit & dashboard

| Method & path | Permission | Notes |
|---|---|---|
| `GET /audit-logs` | `audit.view` | `?q&action=<prefix>&page&pageSize` |
| `GET /dashboard/overview` | `assessment.view` | Live aggregates: cards, findings by severity/status, targets by status, 12-week activity, recent activity |

## Health (no auth)

`GET /health/live` → `{status:"ok"}`, `GET /health/ready` → also checks the database (503 when it is down).

> A machine-readable OpenAPI document will be generated from the shared Zod schemas in Phase 8. Until then, this file is the reference.
