# PaymentProof

PaymentProof is a website security assessment platform for software development companies and e-commerce teams. It helps teams check a live website before or after launch, identify observable security risks, and receive evidence with practical remediation guidance.

## Product workflow

- **Part A — Public website scan:** Enter a public live website URL and run a passive, read-only inspection. No DNS TXT verification, verification file, website-owner approval, or separate assessment approval is required for this scan.
- **Part B — Deep security assessment:** A company submits its website, requested scope and testing modules, then emails company permission documents to the PaymentProof review team. A platform administrator manually reviews the documents and approves or rejects the request. Approved access is limited to the reviewed host scope, modules and expiry window. Approved active modules include bounded SQL injection indicators, inert reflected-input checks, external SSRF callback verification, read-only API authentication/IDOR checks using owner-provided test identities, and PostgreSQL metadata review using an operator-allowlisted TLS read-only connector.
- **Deep-scan review:** Platform administrators use the review queue to record document receipt, review notes, approved scope, modules and expiry. Every decision is recorded in the audit log.
- **Part C — Software-company website review:** Software teams use Part A on websites they build or maintain, before launch and after deployment. They can review the risk score, findings, severity, evidence, and recommended fixes, then scan again after remediation.

**Important:** The no-website-verification workflow applies to passive public observations. Active deep tests require a manually reviewed company request and time-limited scope approval. Users still sign in to PaymentProof, and scans remain isolated to their organization. The scanner does not log in to a target, submit forms, place orders, access private backend resources, or prove an internal vulnerability.

## Status

| Phase | Scope | Status |
|---|---|---|
| 1 | Monorepo, API, database, auth (sessions, MFA, lockout), organizations, RBAC, dashboard foundation | Existing foundation |
| 2 | Targets, domain verification, authorization records, assessment scope & lifecycle | Existing foundation; manual website intake is separate |
| 3 | Public website scanner (HTTP, TLS, headers, cookies, JS inventory, crawl, public API discovery) | Implemented passive baseline and PostgreSQL-backed leased deep-scan queue; dedicated worker deployment and operator retry controls remain outstanding |
| 4 | Payment research lab (synthetic merchant, orders, webhook events, PP-001…PP-012) | Synthetic lab implemented; PP-010/PP-011 are explicit policy simulations; Stripe/PayHere sandbox checkout and signed webhook adapters added |
| 5 | Payment security engine and provider adapters | Mock checks plus Stripe test-mode / PayHere sandbox adapters; requires deployment sandbox credentials and webhook URLs; production payment processing is not supported |
| 6 | Evidence center, findings, risk scoring, PDF / JSON / SARIF reports | Deep-scan PDF snapshots stored in PostgreSQL with SHA-256 hashes; machine-readable JSON and SARIF 2.1.0 export implemented; retest parent linkage and finding-code deltas implemented; advanced evidence diff remains outstanding |
| 7 | Notifications, invitations, API keys, subscription plans | Existing schema/foundation; end-to-end workflows require further implementation |
| 8 | Hardening: Redis rate-limit store, CSP, lint and regression coverage | In progress; current branch changes have not been build/typecheck/test validated |
| 9 | Production deployment, monitoring (OpenTelemetry), backups | Partially scaffolded (Dockerfiles, Compose, Nginx, CI) |

The public Website Scanner is available from the dashboard and runs independently of target registration, domain verification, and target approval. Deep payment assessments remain a separate controlled workflow; unfinished modules are labelled by phase.

Recent security-engine improvements include stricter HSTS/CSP posture checks, correct DMARC lookup at `_dmarc.<domain>`, SPF duplicate/permissive-policy indicators, a bounded DKIM selector probe, heuristic same-asset XSS source/sink correlation, and atomic mock payment settlement with database-backed event and transaction uniqueness. A leased PostgreSQL deep-scan queue backs a dashboard for approved assessments and stored results.

The deep-scan engine now covers the full A–I capability set behind per-module admin approval: active CSRF token-binding, active open-redirect, template/OS injection probes, out-of-band XXE, insecure file-upload, active clickjacking and stored-XSS checks; mutating authorization probes (BOLA/BFLA/mass-assignment/privilege-escalation), password-reset flow checks, and GraphQL authorization tests; payment and business-logic probes (webhook signature/replay, coupon abuse, race conditions, refund abuse, workflow bypass); API rate-limit probing; and passive supply-chain and recon checks (SRI, Magecart script-change monitoring, OSV.dev dependency/CVE matching, technology fingerprinting, Certificate-Transparency subdomain enumeration). Findings export to PDF, JSON and SARIF 2.1.0.

Every run executes in an operator-selected run mode — PASSIVE, SAFE_ACTIVE (default) or FULL — derived from the approved modules and never auto-escalated; a FULL (destructive/payment-mutating) run requires a one-time `fullModeConfirmed` + `confirmedHost` confirmation in addition to each module's own human-attestation flags and the production-safety-guard hard-floor blocks. All outbound target traffic still flows through the central SSRF-safe fetch gate; reflected-input uses only an inert element, SSRF/XXE verification uses a unique external callback and never probes private/internal addresses, live API authorization uses bounded read-only GETs with owner-provided two-tenant tokens, and PostgreSQL metadata review stays catalog-only, TLS-only and host-allowlisted. Stripe and PayHere integrations are sandbox-only.

## Deployment

See [`documentation/deployment-checklist.md`](documentation/deployment-checklist.md) for production environment variables, HTTPS callback/webhook URLs, sandbox credentials, reverse-proxy requirements, database migration precautions, and the remaining staging validation checklist. Deployment is not complete until the operator supplies and configures these values on the hosting environment.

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
npm test -w @paymentproof/security-utils   # unit tests: SSRF guard, scope, TOTP vectors, crypto, redaction
npm test -w @paymentproof/api              # integration + module tests against PostgreSQL (needs db:start)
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
