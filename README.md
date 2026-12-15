# PaymentProof

Authorized security assessment platform for e-commerce payment flows. PaymentProof helps website owners and authorized testers find out whether their checkout, webhook, order-state and fulfilment logic can be made to treat an unpaid order as paid, and produces evidence plus remediation guidance.

> **Authorization first.** Nothing is tested until the domain owner has proven control (DNS TXT or well-known file), an approver with MFA has signed an authorization record, and an assessment with explicit scope, methods and time window has been approved. Public observations are never presented as confirmed backend vulnerabilities.

## Status

| Phase | Scope | Status |
|---|---|---|
| 1 | Monorepo, API, database, auth (sessions, MFA, lockout), organizations, RBAC, dashboard foundation | **Done, tested** |
| 2 | Targets, domain verification, authorization records, assessment scope & lifecycle | **Done, tested** |
| 3 | Website scanner (HTTP, TLS, headers, cookies, JS inventory, checkout, provider detection) + BullMQ workers | Planned |
| 4 | Payment research lab (demo store, mock gateway, mock warehouse, PP-001…PP-012) | Planned |
| 5 | Payment security engine, provider adapters (mock, Stripe test, PayHere sandbox) | Planned |
| 6 | Evidence center, findings, risk scoring, PDF/JSON/CSV reports | Planned |
| 7 | Notifications, invitations, API keys, subscription plans | Planned |
| 8 | Hardening: Redis rate-limit store, nonce CSP, ESLint, extended regression suite | Planned |
| 9 | Production deployment, monitoring (OpenTelemetry), backups | Partially scaffolded (Dockerfiles, Compose, Nginx, CI) |

Sidebar entries for planned modules are visible but disabled and labelled with their phase. Assessments can be created, approved and started today. Their scan jobs are recorded as `QUEUED` and wait for the Phase 3 workers; no request is sent to a target until then.

## Quick start (no Docker)

Requirements: Node.js ≥ 20.19, npm ≥ 10. PostgreSQL runs from npm-provided binaries, so no database install is needed.

```bash
npm install
cp .env.example .env            # then fill SESSION_SECRET, DATA_ENCRYPTION_KEY, PG_PASSWORD (see below)
npm run db:start                # terminal 1 — embedded PostgreSQL 17 on 127.0.0.1:5433
npm run db:migrate              # apply migrations (first run) + generate Prisma client
npm run db:seed                 # roles, permissions, provider registry, PP-001…PP-012 catalogue
npm run dev:api                 # terminal 2 — API on http://127.0.0.1:4000
npm run dev:dashboard           # terminal 3 — dashboard on http://localhost:3000
```

Generate secrets with:

```bash
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
```

Open **http://localhost:3000** (use `localhost`, not `127.0.0.1`: the API's CSRF origin check compares against `APP_ORIGIN`).

## Tests

```bash
npm test -w @paymentproof/security-utils   # 41 unit tests: SSRF guard, scope, TOTP vectors, crypto, redaction
npm test -w @paymentproof/api              # 34 integration tests against PostgreSQL (needs db:start)
npm run typecheck                          # all workspaces
npm run test:e2e                           # Playwright browser flow (needs API + dashboard running)
```

## Repository layout

```
apps/api            Express 5 REST API (/api/v1), sessions, RBAC, tenant isolation
apps/dashboard      Next.js 16 dashboard (App Router, Tailwind 4, TanStack Query, Recharts)
packages/database   Prisma schema, migrations, seed, embedded-Postgres helpers
packages/security-utils  SSRF-safe fetch, scope matching, AES-GCM secret box, TOTP, redaction
packages/shared-types    Enums, RBAC matrix, test-method catalogue (browser-safe)
packages/validation      Zod schemas shared by API and dashboard
infrastructure/     Dockerfiles, Nginx config
documentation/      Architecture, installation, policies, API, security model
tests/e2e           Playwright end-to-end flow
```

## Documentation

- [Architecture & implementation plan](documentation/architecture.md)
- [Installation, configuration & local development](documentation/installation.md)
- [Authorization & scope policy](documentation/authorization-policy.md)
- [Security model & known issues](documentation/security-model.md)
- [API reference](documentation/api-documentation.md)
- [Database](documentation/database.md)
- [Testing methodology](documentation/testing-methodology.md)
- [Design system & chart palette](documentation/design-system.md)
