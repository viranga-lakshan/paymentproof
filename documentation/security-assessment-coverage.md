# Security assessment coverage and safety model

This document describes what PaymentProof currently observes, what it can assess only with explicit owner-provided access, and what must remain in a sandbox. A discovered route or source-code pattern is an indicator, not proof of an exploitable vulnerability.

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

The website intake workflow is administrator-controlled: clients send website details and signed authorization documents by email; a platform administrator manually adds the organization, website URL and email/document reference, confirms the document was received and reviewed, approves exact hosts/modules, and sets an expiry. The passive scanner becomes available only after the request is approved with the `PASSIVE_WEBSITE_SCAN` module. The active deep-scan runner implements bounded SQL injection indicators and safe reflected-input/HTML-context checks against eligible public GET parameters, only when each module is separately requested and approved.

SQL injection checks skip credential-like parameters, cap candidates and response sizes, stay inside the approved host scope, and store response metadata rather than response bodies or returned database rows. Boolean/time differentials are indicators and can be false positives.

Safe reflected-input checks use a unique inert custom HTML element as the probe. They do not use script tags, event handlers, JavaScript URLs, browser execution, form submission or authentication. The verifier only reports a raw HTML reflection indicator when the exact inert element is returned as markup; it does not claim confirmed executable XSS. It checks a small number of discovered public GET parameters, skips credential-like parameter names, stays within the approved host scope, and stores only redacted URL/parameter/status metadata.

The module selection UI intentionally disables modules that do not yet have an execution implementation. Do not mark a requested module as completed merely because it was selected or approved.

## Payment-security lab

Payment manipulation scenarios must execute only against synthetic merchant/customer/order records and a mock payment provider or provider-owned sandbox. The built-in mock merchant implementation is separate from real merchants and must never be repurposed to forge provider events against production payment endpoints.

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
2. A dedicated, read-only database account with narrowly scoped metadata privileges, provided through a secrets manager and used only in an approved environment.

Any future database connector must use read-only transactions, query only approved metadata, enforce statement timeouts, redact identifiers/secrets, and never export customer rows or execute writes.

## Professional report expectations

The dashboard's **Export / Print** action opens the browser print workflow; choose **Save as PDF** to produce a PDF. The report view includes the scan score, module summaries, severity, descriptions, remediation guidance and evidence metadata.

A production-grade downloadable PDF job with immutable report snapshots, signed hashes, retention controls and formal retest history is a separate reporting service milestone; browser printing is not represented as that service.

## Implementation status

| Feature | Status |
|---|---|
| Public passive scan and crawl | Implemented; requires an active administrator-approved website request |
| Public API route inventory | Implemented as discovery only |
| Passive XSS / SSRF / database exposure indicators | Implemented as review indicators only |
| Security headers, CSP, cookies, TLS and DNS | Implemented |
| Bounded SQL injection indicator checks | Implemented behind manual approval and persisted database-backed queue |
| Active API auth/authz and IDOR | Not implemented; synthetic policy simulator only; live integration requires owner-provided test identities, endpoints and synthetic data |
| Active SSRF callback verification | Not implemented; requires a deployed operator-controlled callback receiver, per-assessment tokens and explicit approval |
| Reflected XSS verification | Implemented as bounded inert reflected-input / raw HTML-context indicator; no JavaScript execution |
| Database metadata connector | Not implemented; requires owner-provided read-only metadata credentials and secret-manager delivery |
| Payment business-logic testing | Synthetic PP-001…PP-012 catalogue; PP-010 and PP-011 now run deterministic policy simulations, not live subscription/configuration integration |
| Mock payment processing concurrency | Secure mock path uses a single database transaction, atomic PENDING-to-PAID update, unique event id and unique merchant transaction constraints | Applies only to synthetic PaymentProof lab records; not a real provider adapter |
| Webhook signature/replay and fulfilment tests | Must remain in mock/provider sandbox |
| Browser print-to-PDF | Implemented |
| Managed PDF generation, signed immutable snapshots | Not implemented; browser print remains the only PDF export path |\n| Deep-scan retest lineage | Basic retest queueing and parent-run history implemented; automated finding-delta comparison and retest PDF are outstanding |

Never report an unimplemented module as passed. Reports must distinguish **observed**, **suspected**, **not tested**, and **not applicable**.


The organization dashboard now exposes approved deep-assessment requests, allows a member with the scan-create permission to enqueue separately approved SQL injection and/or safe reflected-input modules, polls queued/running jobs, and displays stored findings and evidence metadata. Completed runs can be retested while the original authorization remains active; each retest stores a parent-run reference so the history can be traced. A normalized before/after finding-delta view is not yet implemented. The client dashboard still cannot submit arbitrary URLs or change the approved scope.

## Deep-scan job execution

Authorized SQL-injection assessments are persisted as `QUEUED` jobs in PostgreSQL rather than launched as fire-and-forget request callbacks. The API worker claims jobs with `FOR UPDATE SKIP LOCKED`, a renewable lease and a fencing token, so multiple API instances can share the queue and an expired lease can be reclaimed after a worker crash. The worker re-checks that the request remains approved, unexpired and explicitly includes the selected `SQL_INJECTION_SAFE` and/or `XSS_REFLECTION_SAFE` module immediately before executing. A partial unique index permits only one queued/running job per authorization request. This is a lightweight database-backed queue; it is not BullMQ/Redis and does not yet provide a separate horizontally scaled worker deployment or operator retry controls.

## Synthetic Payment Security Lab (implemented)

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

**Important limitation:** this is a policy simulator, not an active scanner for customer APIs. It does not accept credentials, call supplied endpoints, or inspect a real application's authorization logic. A separate authorized integration is required for real API testing, using owner-provided least-privilege test identities, explicitly approved endpoints, synthetic records, strict request budgets and no destructive operations.

## Administrator-managed website intake

Clients do not submit website URLs through the dashboard. They email the PaymentProof team their company/contact details, website URL, requested scope, and signed authorization document. A platform administrator creates the intake record against the correct organization, records an email/document reference, manually reviews the document, approves the host scope and selects `PASSIVE_WEBSITE_SCAN` (and optionally the separately implemented `SQL_INJECTION_SAFE` and/or `XSS_REFLECTION_SAFE` module). Approval is MFA-protected and expires after the configured validity window. The scanner UI lists only approved, unexpired passive-scan requests; the scan API accepts the request ID rather than a caller-supplied URL and derives the target URL from the approved record. This prevents clients from changing the scan destination after approval.

The client-facing Deep Scan Access page is now informational only and the client submission navigation has been removed. The platform administrator uses **Administration → Deep Scan Reviews** to add and review websites.

## Dashboard navigation

Payment Security Lab and API Auth & IDOR Lab are enabled for organization members with the lab viewing permission. Management actions remain separately protected by the lab management permission and MFA.
