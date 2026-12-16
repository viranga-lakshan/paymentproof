# Security assessment coverage and safety model

This document describes what PaymentProof currently observes, what it can assess only with explicit owner-provided access, and what must remain in a sandbox. A discovered route or source-code pattern is an indicator, not proof of an exploitable vulnerability.

## Available in the current public website scan

The public scanner is read-only. It makes normal HTTP(S) reads to the submitted public host, follows the existing bounded crawl policy, and inspects browser-delivered material. It does not authenticate, submit forms, execute JavaScript, mutate records, or call discovered API routes with attack payloads.

| Area | Current coverage | Important limitation |
|---|---|---|
| TLS, HTTPS, headers, cookies, DNS | Direct observation of response and DNS configuration | Does not inspect private server configuration |
| Public frontend and API discovery | Crawled public pages/assets and API-like route references | Discovery is not an API security test |
| XSS | Static indicators for inline handlers and risky DOM sink names | No source-to-sink proof and no script execution |
| SSRF | URL-fetch/redirect-style parameter names and public indicators | No requests to loopback, private, metadata, or internal services |
| Database exposure | Detects selected credential/connection-string patterns and database error signatures in public HTML | Values are not retained; no database connection or table enumeration |
| CORS/CSP and security headers | Response header configuration checks | A header anomaly alone does not establish data exposure |

## Available with manual authorization

The Deep Scan Access workflow requires the requester to submit company authorization documents by email and a platform administrator to confirm receipt, approve exact hosts/modules, and set an expiry. The active deep-scan runner currently implements only bounded SQL injection indicators against eligible public GET parameters.

SQL injection checks skip credential-like parameters, cap candidates and response sizes, stay inside the approved host scope, and store response metadata rather than response bodies or returned database rows. Boolean/time differentials are indicators and can be false positives.

The module selection UI intentionally disables modules that do not yet have an execution implementation. Do not mark a requested module as completed merely because it was selected or approved.

## Payment-security lab

Payment manipulation scenarios must execute only against synthetic merchant/customer/order records and a mock payment provider or provider-owned sandbox. The built-in mock merchant implementation is separate from real merchants and must never be repurposed to forge provider events against production payment endpoints.

The payment scenarios to support in the lab are:

- Server-side amount and currency recalculation (ignore client-supplied totals).
- Payment status derived only from verified provider state.
- Order transitions constrained by a server-side state machine.
- Webhook signature, timestamp and event-idempotency validation.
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
| Public passive scan and crawl | Implemented |
| Public API route inventory | Implemented as discovery only |
| Passive XSS / SSRF / database exposure indicators | Implemented as review indicators only |
| Security headers, CSP, cookies, TLS and DNS | Implemented |
| Bounded SQL injection indicator checks | Implemented behind manual approval |
| Active API auth/authz and IDOR | Not implemented; requires owner-provided test identities and synthetic data |
| Active SSRF callback verification | Not implemented; requires an operator-controlled callback service and explicit approval |
| Reflected XSS verification | Not implemented; requires safe staging fixtures and non-executing verification |
| Database metadata connector | Not implemented; requires owner-provided read-only access |
| Payment business-logic testing | Existing mock-lab foundation; keep all scenarios synthetic |
| Webhook signature/replay and fulfilment tests | Must remain in mock/provider sandbox |
| Browser print-to-PDF | Implemented |
| Managed PDF generation, signed immutable snapshots and retest workflow | Not implemented |

Never report an unimplemented module as passed. Reports must distinguish **observed**, **suspected**, **not tested**, and **not applicable**.
