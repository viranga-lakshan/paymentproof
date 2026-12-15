# Testing methodology

## Platform test suites (implemented)

| Suite | Location | Runs against | Count |
|---|---|---|---|
| Unit: security primitives | `packages/security-utils/test` | Pure functions + a loopback HTTP server | 41 |
| Integration: API | `apps/api/test` | Real Express app (supertest) + dedicated PostgreSQL test DB | 34 |
| End-to-end | `tests/e2e` | Real browser (Playwright/Chromium) → dashboard → API → PostgreSQL | 1 flow, 10 stages |

Integration tests never mock the database. A global setup migrates and seeds `TEST_DATABASE_URL` and truncates tenant data once per run. DNS verification is tested through an injectable TXT resolver. HTTP verification is tested against real local servers, including one that redirects off-host.

Each security-critical test is written to fail if its control is removed. That was checked by temporarily disabling the tenant membership check and the redirect re-validation and confirming that the matching tests fail.

## Assessment methodology (product)

1. **Authorize:** ownership verification → MFA-gated approval → scoped, time-boxed assessment approval.
2. **Observe (Mode A):** non-destructive public inspection. Results are labelled *public observation*, and backend controls that cannot be observed are reported as *requires authorized deep audit*, never as vulnerabilities.
3. **Test (Mode B):** sandbox, staging or lab only, with synthetic users, test credentials and mock fulfilment. Each PP test records preconditions, action, expected result, observed result and evidence.
4. **Evidence:** redacted, hashed (SHA-256) and chained per assessment. A finding can be marked **Confirmed** only when the evidence demonstrates it. Otherwise it is *Suspected* or *Needs manual review*.
5. **Score:** technical severity (CVSS 4.0 where applicable), business impact, exploitability and evidence confidence are kept separate, and the reasoning is recorded in `Finding.severityRationale`.
6. **Report & retest:** every finding includes retest instructions. Retest results move the status to *Fixed* or *Retest passed*.

## PP test catalogue (seeded; engines arrive in Phases 4–5)

| ID | Name | Expected secure behaviour |
|---|---|---|
| PP-001 | Frontend payment success validation | Client success messages never mark an order paid |
| PP-002 | Webhook signature validation | Invalid signatures, raw-body tampering, stale timestamps and duplicates are rejected |
| PP-003 | Amount & currency validation | A mismatched amount or currency never marks an order paid |
| PP-004 | Duplicate event protection | Idempotent transitions |
| PP-005 | Failed payment handling | Failed, cancelled or declined payments leave the order unpaid |
| PP-006 | Transaction ID binding | Transaction must match merchant, order and customer |
| PP-007 | Payment state transitions | Only valid, verified transitions |
| PP-008 | Order confirmation integrity | Confirmation depends on server-side verification |
| PP-009 | Fulfilment authorization | Mock warehouse releases only after verified payment |
| PP-010 | Subscription billing integrity | Amount, interval and cancellation validated server-side |
| PP-011 | Merchant configuration auditing | MFA, permissions and complete audit trail for payment settings |
| PP-012 | Transaction reconciliation | Order, gateway, webhook, backend and fulfilment records agree |

The research lab will ship secure and intentionally vulnerable fixtures. Acceptance requires the secure fixture to pass every PP test and each vulnerable fixture to produce its intended finding with evidence.
