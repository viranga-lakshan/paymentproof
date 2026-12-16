# PaymentProof

PaymentProof is a website security assessment platform for software development companies and e-commerce teams. It helps teams check a live website before or after launch, identify observable security risks, and receive evidence with practical remediation guidance.

## Product workflow

- **Part A — Public website scan:** Enter a public live website URL and run a passive, read-only inspection. No DNS TXT verification, verification file, website-owner approval, or separate assessment approval is required for this scan.
- **Part B — Deep security assessment:** A company submits its website, requested scope and testing modules, then emails company permission documents to the PaymentProof review team. A platform administrator manually reviews the documents and approves or rejects the request. Approved access is limited to the reviewed host scope, modules and expiry window. The first active module now performs bounded, non-destructive SQL injection checks against discovered public GET query parameters; additional authenticated API/backend modules remain under development.
- **Deep-scan review:** Platform administrators use the review queue to record document receipt, review notes, approved scope, modules and expiry. Every decision is recorded in the audit log.
- **Part C — Software-company website review:** Software teams use Part A on websites they build or maintain, before launch and after deployment. They can review the risk score, findings, severity, evidence, and recommended fixes, then scan again after remediation.

**Important:** The no-website-verification workflow applies to passive public observations. Active deep tests require a manually reviewed company request and time-limited scope approval. Users still sign in to PaymentProof, and scans remain isolated to their organization. The scanner does not log in to a target, submit forms, place orders, access private backend resources, or prove an internal vulnerability.

## Status

| Phase | Scope | Status |
|---|---|---|
| 1 | Monorepo, API, database, auth (sessions, MFA, lockout), organizations, RBAC, dashboard foundation | Existing foundation |
| 2 | Targets, domain verification, authorization records, assessment scope & lifecycle | Existing foundation; manual website intake is separate |
| 3 | Public website scanner (HTTP, TLS, headers, cookies, JS inventory, crawl, public API discovery) | Implemented passive baseline and PostgreSQL-backed leased deep-scan queue; dedicated worker deployment and operator retry controls remain outstanding |
| 4 | Payment research lab (synthetic merchant, orders, webhook events, PP-001…PP-012) | Synthetic lab implemented; PP-010/PP-011 deterministic policy simulations added (not live billing/configuration integrations) |
| 5 | Payment security engine and provider adapters | Mock payment checks implemented and hardened; real Stripe/PayHere provider adapters are not implemented |
| 6 | Evidence center, findings, risk scoring, PDF/JSON/CSV reports | Existing findings/evidence foundation; browser print is available; managed report generation and retest history remain outstanding |
| 7 | Notifications, invitations, API keys, subscription plans | Existing schema/foundation; end-to-end workflows require further implementation |
| 8 | Hardening: Redis rate-limit store, CSP, lint and regression coverage | In progress; validation has not been run for the current branch changes |
| 9 | Production deployment, monitoring (OpenTelemetry), backups | Partially scaffolded (Dockerfiles, Compose, Nginx, CI) |

The public Website Scanner is available from the dashboard and runs independently of target registration, domain verification, and target approval. Deep payment assessments remain a separate controlled workflow; unfinished modules are labelled by phase.

Recent security-engine improvements on this branch include stricter HSTS/CSP posture checks, correct DMARC lookup at `_dmarc.<domain>`, SPF duplicate/permissive-policy indicators, heuristic same-asset XSS source/sink correlation, and atomic mock payment settlement with database-backed event and transaction uniqueness. The branch also includes a leased PostgreSQL deep-scan queue and a dashboard for approved SQL assessments and stored results. A separately requested and approved reflected-input module uses only an inert custom HTML element to identify raw HTML reflection; it does not execute JavaScript or confirm exploitability. These are code changes only; no tests, builds, or live target scans have been run for this update.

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
