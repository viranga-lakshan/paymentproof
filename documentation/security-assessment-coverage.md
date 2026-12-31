# Security assessment coverage and safety model

This document describes what PaymentProof currently observes, what it can assess only with explicit owner-provided access, and what must remain in a sandbox. A discovered route or source-code pattern is an indicator, not proof of an exploitable vulnerability.

## Run modes (operator-selected, never auto-escalated)

Every deep-scan run executes in exactly one run mode, derived from the most intrusive approved module (`run-mode.ts`, `effectiveRunMode`). The tool never auto-detects live vs. staging and never escalates on its own.

| Mode | Meaning | Example modules |
|---|---|---|
| **PASSIVE** | Read-only observation of material the target already serves; no crafted input, no state change | `PASSIVE_WEBSITE_SCAN`, `DATABASE_METADATA`, `SRI_CHECK_SAFE`, `SCRIPT_CHANGE_MONITOR_SAFE`, `DEPENDENCY_CVE_CHECK_SAFE`, `TECH_FINGERPRINT_SAFE`, `SUBDOMAIN_ENUM_SAFE`, `API_SECURITY`, `PAYMENT_PRICE_INTEGRITY`, `TOKEN_API_CAPABILITY` |
| **SAFE_ACTIVE** (default) | Bounded, inert, non-destructive active probing | `SQL_INJECTION_SAFE`, `XSS_REFLECTION_SAFE`, `SSRF_CALLBACK_SAFE`, `DOM_XSS_BROWSER`, `CSRF_ACTIVE_SAFE`, `OPEN_REDIRECT_ACTIVE_SAFE`, `INJECTION_PROBES_SAFE`, `XXE_PROBE_SAFE`, `FILE_UPLOAD_PROBE_SAFE`, `PASSWORD_RESET_CHECKS_SAFE`, `API_GRAPHQL_AUTHZ_TESTS` (query), `API_RATE_LIMIT_PROBE_SAFE`, `STORED_XSS_SAFE`, `CLICKJACKING_ACTIVE_SAFE` |
| **FULL** | Destructive / payment-mutating, state-changing probes | `PAYMENT_ACTIVE_TAMPERING`, `MUTATING_AUTHZ_TESTS`, `PAYMENT_WEBHOOK_SECURITY_TESTS`, `PAYMENT_COUPON_ABUSE_TEST`, `PAYMENT_RACE_CONDITION_TEST`, `PAYMENT_REFUND_ABUSE_TEST`, `WORKFLOW_BYPASS_TEST` |

A FULL-tier run is refused at `start-orchestration` with `FULL_MODE_CONFIRMATION_REQUIRED` unless the operator passes `fullModeConfirmed: true` with a matching `confirmedHost` — a one-time confirmation that active destructive/payment testing is enabled for that host and owner-approved. FULL-tier modules additionally remain behind their own second human-attestation flags (`activeTamperingAuthorized` / `mutatingAuthzTestsAuthorized`) and the `production-safety-guard` hard-floor blocks; the run-mode layer adds a gate, it does not relax any existing one.

## Available in the current public website scan

The public scanner is read-only. It makes normal HTTP(S) reads only to a website URL stored in an active administrator-approved request, follows the existing bounded crawl policy, and inspects browser-delivered material. It does not accept an arbitrary URL from the client scanner form, authenticate to the target, submit forms, execute JavaScript, mutate records, or call discovered API routes with attack payloads.

| Area | Current coverage | Important limitation |
|---|---|---|
| TLS, HTTPS, headers, cookies, DNS | Direct observation of response and DNS configuration; HSTS max-age, CSP script policy, SPF duplicates/permissive `+all`, and DMARC policy posture are checked | Does not inspect private server configuration |
| Public frontend and API discovery | Crawled public pages/assets and API-like route references | Discovery is not an API security test |
| XSS | Static indicators for inline handlers, risky DOM sinks, and same-asset browser-input/API source plus DOM-sink co-occurrence | Heuristic co-occurrence is not taint analysis, runtime proof, or a confirmed exploit; no script execution |
| SSRF | URL-fetch/redirect-style parameter names and public indicators | No requests to loopback, private, metadata, or internal services |
| Database exposure | Detects selected credential/connection-string patterns and database error signatures in public HTML | Values are not retained; no database connection or table enumeration |
| CORS/CSP and security headers | Response header configuration checks | A header anomaly alone does not establish data exposure |

## Available with manual authorization

The website intake workflow is administrator-controlled: clients send website details and signed authorization documents by email; a platform administrator manually adds the organization, website URL and email/document reference, confirms the document was received and reviewed, approves exact hosts/modules, and sets an expiry. The passive scanner becomes available only after the request is approved with the `PASSIVE_WEBSITE_SCAN` module. Separately approved active modules include bounded SQL injection indicators, inert reflected-input checks, public GET-only SSRF callback verification, live read-only API authentication/IDOR checks using owner-supplied test identities, and PostgreSQL metadata-only review using an encrypted TLS read-only connector.

SQL injection checks skip credential-like parameters, cap candidates and response sizes, stay inside the approved host scope, and store response metadata rather than response bodies or returned database rows. Boolean/time differentials are indicators and can be false positives.

Safe reflected-input checks use a unique inert custom HTML element as the probe. They do not use script tags, event handlers, JavaScript URLs, browser execution, form submission or authentication. The verifier only reports a raw HTML reflection indicator when the exact inert element is returned as markup; it does not claim confirmed executable XSS. It checks a small number of discovered public GET parameters, skips credential-like parameter names, stays within the approved host scope, and stores only redacted URL/parameter/status metadata.

SSRF callback checks send a unique tokenized URL for the operator-controlled external HTTPS receiver only to a small number of eligible same-origin GET parameters with URL-like names. The receiver stores callback counts and limited metadata; a hit confirms an outbound request from the target environment, not access to internal/private services. No internal, private, loopback, link-local or metadata destination is probed.

The module selection UI intentionally disables modules that do not yet have an execution implementation. Do not mark a requested module as completed merely because it was selected or approved.

## Payment-security lab

Payment manipulation scenarios must execute only against synthetic merchant/customer/order records and a mock payment provider or provider-owned sandbox. The built-in mock merchant implementation remains separate from real merchants. Optional Stripe and PayHere adapters create sandbox checkouts only and verify signed provider notifications before settling the matching synthetic lab order. Stripe configuration accepts `sk_test_` keys only; PayHere uses its sandbox checkout URL. These adapters must not be repurposed for production payments.

The payment scenarios to support in the lab are:

- Server-side amount and currency recalculation (ignore client-supplied totals).
- Payment status derived only from verified provider state.
- Order transitions constrained by a server-side state machine.
- Webhook signature and event-idempotency validation (the synthetic signature covers the event ID, order, status, amount, currency and transaction ID).
- Duplicate/replay event handling.
- Checkout completion and fulfilment authorization.
- Fulfilment exactly once after verified payment.

No real payment, real order, real fulfilment or real customer record is used.

## API authentication and authorization

A reliable authentication/authorization assessment needs owner-supplied, least-privilege test accounts for at least two roles/tenants and synthetic records created for the assessment. The scanner must not guess passwords, enumerate real user identifiers, or attempt to access another customer's records. Tests should compare the expected role/resource matrix with responses from the approved staging environment.

## Database security review

A public website URL cannot reveal private database tables, records, database users, grants, network rules or server-side source code. These require one of:

1. A source-code/configuration review supplied by the owner; or
2. A dedicated, read-only PostgreSQL account with narrowly scoped metadata privileges, submitted through the approved connector UI and encrypted at rest.

The connector now requires an exact host-and-port operator allowlist (`DB_METADATA_ALLOWED_HOSTS`, for example `db.example.com:5432`), TLS (`sslmode=require` or stronger), and a dedicated least-privilege PostgreSQL login role. The connection string is encrypted at rest with the platform data-encryption key. It queries PostgreSQL catalogs and selected server settings inside a read-only transaction with a statement timeout; it does not export application rows or execute writes. Database hosts must be allow-listed by the PaymentProof operator before an organization can save its encrypted connection string.

## Operational configuration for external modules

- **SSRF callback:** Set `SSRF_CALLBACK_BASE_URL` to the public HTTPS base path of this deployment, ending in `/api/v1/ssrf-callback`. The receiver stores only callback count and limited request metadata. The callback module sends only this external URL to eligible GET parameters; it never probes internal/private addresses.
- **Database metadata:** Add exact `hostname:port` entries to `DB_METADATA_ALLOWED_HOSTS`. Organizations must supply a dedicated least-privilege PostgreSQL connection string with `sslmode=require` or stronger. The connector rejects unapproved host/port pairs and elevated login roles.
- **Stripe sandbox:** Set `STRIPE_SECRET_KEY` to an `sk_test_` key and `STRIPE_WEBHOOK_SECRET` to the signing secret for `/api/v1/payment-lab/webhooks/stripe`.
- **PayHere sandbox:** Set sandbox merchant ID/secret and a public HTTPS `PAYHERE_NOTIFY_URL` ending in `/api/v1/payment-lab/webhooks/payhere`. Checkout creation always uses the PayHere sandbox host.
- **Live API authorization:** The owner must provide two least-privilege staging bearer tokens and exact synthetic resource paths. Tokens are used for three read-only GET checks, not persisted, and not included in audit metadata.

## Professional report expectations

The dashboard's **Export / Print** action opens the browser print workflow; choose **Save as PDF** to produce a PDF. The report view includes the scan score, module summaries, severity, descriptions, remediation guidance and evidence metadata.

Deep-scan runs now support stored PDF snapshots with SHA-256 integrity hashes and organization-scoped downloads. This is a hash-integrity check, not a public-key digital signature. Long-term retention policy, object-storage archival and detailed evidence-by-evidence diffing remain separate hardening tasks.

## Implementation status

| Feature | Status |
|---|---|
| Public passive scan and crawl | Implemented; requires an active administrator-approved website request |
| Public API route inventory | Implemented as discovery only |
| Passive XSS / SSRF / database exposure indicators | Implemented as review indicators only |
| Security headers, CSP, cookies, TLS and DNS | Implemented |
| Bounded SQL injection indicator checks | Implemented behind manual approval and persisted database-backed queue |
| Active API auth/authz and IDOR | Implemented as three bounded read-only GET checks; requires owner-provided two-tenant test tokens and synthetic resource paths; no writes or redirects |
| Active SSRF callback verification | Implemented for eligible public GET URL-like parameters; requires configured public HTTPS callback base URL and explicit module approval; private/internal targets are blocked |
| Reflected XSS verification | Implemented as bounded inert reflected-input / raw HTML-context indicator; no JavaScript execution |
| Database metadata connector | Implemented for PostgreSQL catalogs/settings only; TLS required, host must be operator-allowlisted, credential encrypted at rest; dedicated read-only role required |
| Payment business-logic testing | Synthetic PP-001…PP-012 catalogue; PP-010/011 are policy simulations, separate from live recurring billing/configuration workflows |
| Mock payment processing concurrency | Secure mock path uses a single database transaction, atomic PENDING-to-PAID update, unique event id and unique merchant transaction constraints | Provider callbacks are signature-verified, but settlement remains limited to synthetic PaymentProof lab orders |
| Stripe / PayHere | Sandbox checkout creation and signature-verified webhook adapters implemented; requires test credentials and public webhook configuration; production keys are rejected/not supported |
| Webhook signature/replay and fulfilment tests | Synthetic lab plus provider sandbox settlement; no production payment processing |
| Browser print-to-PDF | Implemented |
| Managed PDF generation and immutable snapshots | Implemented for deep-scan runs; PDF bytes and snapshot stored in PostgreSQL with SHA-256 integrity hash; no public-key digital signature |
| Deep-scan retest lineage | Parent-run linkage and finding-code delta (new/persistent/resolved) implemented; detailed evidence diff remains outstanding |
| Active CSRF token-binding (`CSRF_ACTIVE_SAFE`) | Implemented; compares the anti-CSRF token across two unauthenticated page loads; never submits a form |
| Active open-redirect (`OPEN_REDIRECT_ACTIVE_SAFE`) | Implemented; sends a non-resolvable `.invalid` canary and reads the returned `Location`; never follows the redirect |
| Injection probes (`INJECTION_PROBES_SAFE`) | Implemented; bounded arithmetic-only template-injection and echo-marker / 2s-sleep OS command-injection probes on discovered GET params |
| Out-of-band XXE (`XXE_PROBE_SAFE`) | Implemented; verified via the operator-controlled callback receiver; never targets a local file or internal address |
| Insecure file upload (`FILE_UPLOAD_PROBE_SAFE`) | Implemented; uploaded content is always inert plain text regardless of filename/MIME |
| Active clickjacking (`CLICKJACKING_ACTIVE_SAFE`) | Implemented; loads the homepage in a cross-origin iframe in a headless browser and observes whether framing is blocked by XFO/CSP |
| Stored XSS (`STORED_XSS_SAFE`) | Implemented; submits one inert canary to an admin-configured write surface and re-checks a separate view surface; `NOT_TESTED` unless surfaces configured |
| Mutating authorization probes (`MUTATING_AUTHZ_TESTS`) | Implemented behind FULL mode + `mutatingAuthzTestsAuthorized`; cross-tenant BOLA write, mass assignment, privilege escalation, BFLA against synthetic Account A/B |
| Password-reset flow checks (`PASSWORD_RESET_CHECKS_SAFE`) | Implemented; user-enumeration, host-header injection and token-shape checks against the synthetic account / a nonexistent address; never completes a reset |
| GraphQL authorization tests (`API_GRAPHQL_AUTHZ_TESTS`) | Implemented; cross-tenant BOLA/BFLA using admin-supplied operation bodies; query = SAFE_ACTIVE, mutation requires `mutatingAuthzTestsAuthorized` |
| API rate-limit probe (`API_RATE_LIMIT_PROBE_SAFE`) | Implemented; fixed 12-request GET burst against ≤2 endpoints with backoff, observes 429/Retry-After; not a load test |
| Webhook signature/replay probe (`PAYMENT_WEBHOOK_SECURITY_TESTS`) | Implemented behind FULL mode; sends synthetic crafted events only, judged by HTTP acceptance; hard-blocks all other payment paths |
| Coupon-abuse probe (`PAYMENT_COUPON_ABUSE_TEST`) | Implemented behind FULL mode; bounded double-redemption of one admin-supplied code; never reaches checkout |
| Race-condition probe (`PAYMENT_RACE_CONDITION_TEST`) | Implemented behind FULL mode; fixed small concurrent-request TOCTOU probe; not a load test |
| Refund-abuse probe (`PAYMENT_REFUND_ABUSE_TEST`) | Implemented behind FULL mode; over-amount and double-refund acceptance against an admin-configured refund-request endpoint; refund path only |
| Workflow-bypass probe (`WORKFLOW_BYPASS_TEST`) | Implemented behind FULL mode; one request to a later workflow step without prerequisites; hard-blocks pay/charge/capture/refund paths |
| SRI check (`SRI_CHECK_SAFE`) | Implemented; flags cross-origin scripts/styles with no `integrity` attribute |
| Magecart script-change monitor (`SCRIPT_CHANGE_MONITOR_SAFE`) | Implemented; diffs the script inventory against the previous run's stored baseline; never fetches third-party script content |
| Dependency/CVE matching (`DEPENDENCY_CVE_CHECK_SAFE`) | Implemented; OSV.dev lookups for identifiable client-side libraries, capped at 20 per scan |
| Technology fingerprinting (`TECH_FINGERPRINT_SAFE`) | Implemented; single-fetch stack identification from headers/cookies/meta/body; flags disclosed version banners |
| Subdomain enumeration (`SUBDOMAIN_ENUM_SAFE`) | Implemented; Certificate Transparency (crt.sh) up to 100 names with bounded DNS confirmation; never HTTP-probes a discovered subdomain |
| DKIM selector probe | Implemented as part of the DNS module; bounded common-selector lookup at `<selector>._domainkey.<host>` |
| JSON + SARIF 2.1.0 export | Implemented; deep-scan runs export machine-readable findings (`report.json`, `report.sarif`) alongside the PDF |
| Run-mode layer + FULL confirmation | Implemented; PASSIVE/SAFE_ACTIVE/FULL derived from approved modules; FULL runs require one-time `fullModeConfirmed` + `confirmedHost`; never auto-escalates |

Never report an unimplemented module as passed. Reports must distinguish **observed**, **suspected**, **not tested**, and **not applicable**.


The organization dashboard exposes approved deep-assessment requests, enqueues separately approved SQL injection, inert reflected-input and SSRF callback modules, and displays callback observations and stored findings. API auth/IDOR and database metadata checks run through separate owner-credential workflows. Completed queued runs can be retested while the original authorization remains active; each retest stores a parent-run reference and a finding-code delta. PDF snapshots are stored with SHA-256 hashes. The client dashboard cannot submit arbitrary URLs or change the approved scope.

## Deep-scan job execution

Authorized SQL-injection, safe reflected-input and SSRF callback assessments are persisted as `QUEUED` jobs in PostgreSQL rather than launched as fire-and-forget request callbacks. The API worker claims jobs with `FOR UPDATE SKIP LOCKED`, a renewable lease and a fencing token, so multiple API instances can share the queue and an expired lease can be reclaimed after a worker crash. The worker re-checks that the request remains approved, unexpired and explicitly includes each selected `SQL_INJECTION_SAFE`, `XSS_REFLECTION_SAFE` and/or `SSRF_CALLBACK_SAFE` module immediately before executing. A partial unique index permits only one queued/running job per authorization request. This is a lightweight database-backed queue; it is not BullMQ/Redis and does not yet provide a separate horizontally scaled worker deployment or operator retry controls.

## Synthetic Payment Security Lab and provider sandbox adapters (implemented)

The authenticated dashboard route `/payment-security` calls the organization-scoped `/api/v1/payment-lab` API. The backend provisions a synthetic `LOCAL_LAB` target under a reserved `.localhost` name and a mock merchant; it does not make network requests to that hostname. New lab merchants start in **SECURE** mode. Switching to Vulnerable Demo, resetting fixtures, and changing the mode require the `labmerchant.manage` permission and MFA. Running scenarios requires `labmerchant.view`.

The run endpoint executes PP-001…PP-012 against synthetic records only. PP-010 simulates server-owned recurring plan pricing against a client-tampered amount/currency/interval. PP-011 simulates an unauthorized viewer attempting a payment-critical configuration change without MFA or the management permission. Both are deterministic policy simulations; neither creates a real recurring subscription nor changes live platform settings. The API returns scenario evidence and records a redacted audit summary.

## Synthetic API Authentication / IDOR Lab (implemented)

The authenticated dashboard route `/api-security` calls `/api/v1/api-security-lab/run`. It evaluates deterministic policy scenarios using synthetic users and tenant-owned objects:

- Unauthenticated request to a protected resource.
- Cross-tenant object read and update (IDOR / broken object-level authorization).
- Viewer attempting a privileged operation.
- Member attempting to delete another user's private object.
- Authorized owner access within their own tenant.

The Secure policy should pass the defined expected outcomes. Vulnerable Demo intentionally allows requests to demonstrate the impact of missing authentication and authorization checks. The run is audit logged.

**Important limitation:** this is a policy simulator, not an active scanner for customer APIs. It does not accept credentials, call supplied endpoints, or inspect a real application's authorization logic. The live read-only integration now sends exactly three same-origin GET requests: unauthenticated access, owner access to its own synthetic record, and a second-tenant token requesting the first tenant's explicitly supplied synthetic resource path. Credentials are accepted only for the current request, are never persisted or included in audit metadata, and redirects are disabled. It does not enumerate endpoints, send writes, or assess arbitrary routes.

## Administrator-managed website intake

Clients do not submit website URLs through the dashboard. They email the PaymentProof team their company/contact details, website URL, requested scope, and signed authorization document. A platform administrator creates the intake record against the correct organization, records an email/document reference, manually reviews the document, approves the host scope and selects `PASSIVE_WEBSITE_SCAN` (and optionally the separately implemented `SQL_INJECTION_SAFE` and/or `XSS_REFLECTION_SAFE` module). Approval is MFA-protected and expires after the configured validity window. The scanner UI lists only approved, unexpired passive-scan requests; the scan API accepts the request ID rather than a caller-supplied URL and derives the target URL from the approved record. This prevents clients from changing the scan destination after approval.

The client-facing Deep Scan Access page is now informational only and the client submission navigation has been removed. The platform administrator uses **Administration → Deep Scan Reviews** to add and review websites.

## Dashboard navigation

Payment Security Lab and API Auth & IDOR Lab are enabled for organization members with the lab viewing permission. Management actions remain separately protected by the lab management permission and MFA.
