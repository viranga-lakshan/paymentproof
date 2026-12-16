# Authorization & scope policy

PaymentProof separates passive public observation from active/deep testing. The website-owner verification and approval rules in this document apply to the target/assessment workflow and deep tests; they do **not** gate the standalone public website scanner.

## 1. Public website scanner (Part A / Part C)

- A signed-in PaymentProof user with access to their organization can enter a public website URL and start a passive scan immediately.
- No target registration, DNS TXT challenge, well-known verification file, website-owner approval, MFA approval of the target, or assessment approval is required for this passive scan.
- The scan only reads publicly served information through the SSRF-safe network layer: public pages and assets, response headers, TLS details, public DNS, cookie attribute flags, and publicly discoverable frontend/API references.
- It does not authenticate to the website, submit forms, alter data, place orders, call private APIs, or access internal networks. Findings are labelled as public observations and must not be described as confirmed backend vulnerabilities.
- PaymentProof account sign-in, organization isolation, application RBAC, rate limits, and SSRF protections remain enabled. These protect the SaaS platform; they are not website-owner approval steps.

## 2. Manual deep-scan access review

- A company submits its website URL, company/contact details, requested domain scope and requested test modules from its organization.
- The company separately emails its company permission documents to the PaymentProof review team. The application stores an email reference, not uploaded identity documents.
- A PaymentProof platform administrator manually confirms document receipt and review, then approves or rejects the request. Approval requires an MFA-verified platform-admin session when privileged MFA is enabled.
- Approval is limited to the submitted host and explicitly related subdomains, requested modules, and a maximum 30-day access window (default 7 days). A request cannot approve modules that were not requested.
- The request status and review decision are tenant-isolated and audit logged. This approval workflow replaces DNS/file verification for the new manual-review request path; it does not silently grant access to unrelated hosts.
- The current implementation runs bounded SQL injection probes only against discovered public GET query parameters in the approved scope. It records response metadata, not response bodies or database rows. It does not test POST bodies, authenticated routes, or private database services. API authorization, authenticated backend and additional configuration engines remain pending.

## 3. Deep testing modes

| | Mode A: Passive scanning | Mode B: Deep payment testing |
|---|---|---|
| Target approval | `APPROVED_PASSIVE` or `APPROVED_DEEP` | `APPROVED_DEEP` |
| Methods | `PASSIVE_HTTP`, `TLS_INSPECTION`, `SECURITY_HEADERS`, `COOKIE_INSPECTION`, `SCRIPT_INVENTORY`, `CHECKOUT_DISCOVERY`, `PROVIDER_DETECTION` | All, including `WEBHOOK_VALIDATION`, `PAYMENT_LOGIC`, `FULFILMENT_AUTHORIZATION`, `API_SECURITY_ACTIVE`, `ZAP_BASELINE` |
| What results mean | Public observations only. They never prove an internal backend vulnerability. | Evidence from sandbox, staging or lab fixtures using synthetic accounts and test credentials. |

## 4. Target registration

* Public environments (`PRODUCTION`, `STAGING`, `TESTING`) must use a **domain name**. IP literals, `localhost`, `*.local` and single-label hosts are rejected.
* `PRODUCTION` targets must use `https://`.
* `LOCAL_LAB` targets are allowed only when the deployment sets `ALLOW_LOCAL_LAB=true`, and only for hosts in `LAB_ALLOWED_HOSTS`. The API refuses to start in production with lab mode enabled.
* Internationalized domains are normalized to punycode (`bücher.example` → `xn--bcher-kva.example`). Matching always uses the ASCII form.
* **Approved scope** may only contain the target host and its sub-domains (`shop.example.com`, `*.shop.example.com`). Wildcards must have at least two labels (`*.com` is rejected).
* The registrant must tick an explicit ownership/permission attestation. It is stored in the audit log.

## 5. Domain ownership verification

| Method | Proof | Covers |
|---|---|---|
| `DNS_TXT` | TXT record `_paymentproof.<domain>` = `paymentproof-verification=<token>` | The domain and its sub-domains |
| `HTTP_FILE` | `<origin>/.well-known/paymentproof-verification.txt` contains the value on its own line | **The exact host only** |

* Challenges expire after 7 days. Starting a new challenge supersedes any pending one.
* HTTP checks go through `safeFetch`, with scope limited to the exact target host. Redirects to any other host are refused, and so is resolution to private or metadata addresses (except in lab mode).
* A successful verification is valid for `VERIFICATION_VALIDITY_DAYS` (90 by default). After that the target moves to `EXPIRED`, new assessments are blocked and existing approvals stop working until it is re-verified.
* Scope beyond the exact host (sub-domains or wildcards) requires the most recent successful verification to be `DNS_TXT` (`SCOPE_REQUIRES_DNS_VERIFICATION`).
* *Integration token* and *owner-controlled agent* verification are modelled in the schema and planned for Phase 7.

## 6. Target approval (authorization record)

Approval requires the `target.approve` permission (Owner or Security Administrator), **an MFA-verified session**, and a verified target. Each approval stores an `AuthorizationRecord` with:

* the authorizer's name and title, the approving user, and the attestation statement;
* a scope snapshot, allowed methods, and `validFrom`/`validUntil` (at most one year);
* `attestationHash`: SHA-256 over the canonical JSON of the above. Any later change to the record is detectable.

A new approval revokes earlier target-level approvals. Suspending a target revokes all authorizations and cancels active assessments.

## 7. Assessments

Each assessment records: owner, target, environment, mode, allowed methods, include/exclude host rules, start/expiry window (≤ 90 days, within the owner authorization), rate limit, concurrency, and its own authorization record.

Validation on creation:

* Mode must match the target's approval level, and an active, unexpired owner authorization must exist.
* `DEEP`-only methods are rejected in `PASSIVE` assessments.
* **Production:** state-changing methods (`WEBHOOK_VALIDATION`, `PAYMENT_LOGIC`, `FULFILMENT_AUTHORIZATION`, `API_SECURITY_ACTIVE`) are always rejected, and the rate limit is capped at 60 requests/minute.
* Include rules must sit inside the target's approved scope. Exclude rules take precedence at request time.

Lifecycle: approval (`assessment.approve` + MFA) creates a SHA-256-attested record of the exact scope, methods, window and limits. **Start** (`assessment.execute`) re-checks that the target is still approved and the authorization still valid, and that the window is open. Expiry is enforced lazily and cancels outstanding jobs.

## 8. Network egress rules (all outbound requests)

* `http`/`https` only; credentials in URLs are refused; public targets are restricted to ports 80/443/8080/8443.
* Every resolved address must be public unicast. Loopback, RFC 1918, CGNAT, link-local, multicast, reserved, ULA, IPv4-mapped/NAT64/6to4 forms of these, and metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`) are blocked.
* Validation happens **inside the socket's DNS lookup**, so the connection always goes to the validated address. DNS rebinding between check and connect is not possible.
* Every redirect hop is re-validated against scope, exclusions, port and address rules. Hops are capped, and so are response size and time.
* Lab mode allows loopback/private ranges for allow-listed lab hosts only. Link-local and metadata stay blocked.

## 9. Never

PaymentProof does not and will not:

* place real purchases, use live payment credentials, or trigger real shipments;
* change payout or bank settings;
* implement stealth, anti-forensics, log deletion or monitoring evasion;
* store card numbers, CVVs, passwords, session cookie values or API secrets in evidence or reports.
