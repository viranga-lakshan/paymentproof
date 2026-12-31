/**
 * Module tags an administrator can tick when registering a website. Each tag
 * gates exactly one capability; nothing outside an approved tag is executed.
 */
export const IMPLEMENTED_DEEP_SCAN_MODULES: readonly string[] = [
  'PASSIVE_WEBSITE_SCAN',
  'SQL_INJECTION_SAFE',
  'XSS_REFLECTION_SAFE',
  'SSRF_CALLBACK_SAFE',
  'API_SECURITY',
  'DATABASE_METADATA',
  // Evidence-based payment & price integrity review (read-only on production).
  'PAYMENT_PRICE_INTEGRITY',
  // "What can an attacker do with this token / API": read-only reachability sweep.
  'TOKEN_API_CAPABILITY',
  // Browser-instrumented DOM-based XSS sink detection (benign canary, URL fragment only).
  'DOM_XSS_BROWSER',
  // Active CSRF token-binding verification: compares the anti-CSRF token
  // field across two independent unauthenticated page loads. Never submits
  // any form.
  'CSRF_ACTIVE_SAFE',
  // Active open-redirect confirmation: sends a non-resolvable .invalid canary
  // URL and reads the Location header the target itself returns; never
  // follows the redirect or connects to the canary host.
  'OPEN_REDIRECT_ACTIVE_SAFE',
  // Bounded template-injection (arithmetic-only) and OS command-injection
  // (echo marker / 2s sleep only) probes on discovered GET parameters.
  'INJECTION_PROBES_SAFE',
  // Out-of-band XXE verification via the same operator-controlled callback
  // receiver as SSRF_CALLBACK_SAFE; never targets a local file or internal
  // address.
  'XXE_PROBE_SAFE',
  // Non-destructive insecure-file-upload acceptance/exposure check; uploaded
  // content is always inert plain text, regardless of filename/MIME type.
  'FILE_UPLOAD_PROBE_SAFE',
  // Active cart quantity/price/discount tampering probes. State-changing, so
  // it is gated far more strictly than every other tag here: the worker only
  // ever executes it when the website's WebsiteSecurityConfig also has
  // activeTamperingAuthorized=true — a second, dedicated human confirmation
  // (separate from ticking this tag) that this specific website is a
  // non-production environment whose owner authorized active tampering. See
  // payment-security-engine.ts's runActiveCartTamperingChecks and
  // production-safety-guard.ts's 'authorized_staging_cart_tampering' purpose,
  // which additionally hard-blocks checkout/payment/webhook endpoints no
  // matter what this flag says.
  'PAYMENT_ACTIVE_TAMPERING',
  // Mutating authorization-boundary probes: cross-tenant BOLA write, mass
  // assignment, privilege escalation, and BFLA, run against the two
  // synthetic Account A/B test identities. State-changing, so it is gated
  // the same way as PAYMENT_ACTIVE_TAMPERING: the worker only ever executes
  // it when the website's WebsiteSecurityConfig also has
  // mutatingAuthzTestsAuthorized=true — a second, dedicated human
  // confirmation (separate from ticking this tag) that this specific
  // website is a non-production environment whose owner authorized these
  // probes. See mutating-authz-tests.ts and production-safety-guard.ts's
  // 'authorized_mutating_authz_test' purpose, which additionally hard-blocks
  // checkout/payment/webhook/order-finalization endpoints no matter what.
  'MUTATING_AUTHZ_TESTS',
  // Password-reset flow checks (user enumeration, host-header injection,
  // reset-token shape). SAFE_ACTIVE: only ever requests a reset token/email
  // against the synthetic Account A email or a deliberately nonexistent
  // address; never completes a reset or changes a password.
  'PASSWORD_RESET_CHECKS_SAFE',
  // Webhook signature + replay acceptance probes: only synthetic,
  // module-crafted event payloads are ever sent, to a configured webhook/
  // IPN endpoint, and the result is judged by HTTP-layer acceptance only
  // (never by observing a real order/fulfilment side effect). State-changing
  // in principle, so it is gated the same way as PAYMENT_ACTIVE_TAMPERING:
  // the worker only ever executes it when the website's WebsiteSecurityConfig
  // also has activeTamperingAuthorized=true (same shared confirmation, same
  // risk class). See webhook-security-tests.ts and production-safety-guard.ts's
  // 'authorized_webhook_signature_probe' purpose, which additionally
  // hard-blocks every other checkout/payment/charge/capture/refund path.
  'PAYMENT_WEBHOOK_SECURITY_TESTS',
  // Bounded double-redemption probe of a single admin-supplied coupon code
  // against a cart/coupon-apply endpoint; never reaches checkout or payment.
  // Gated the same way as PAYMENT_ACTIVE_TAMPERING (shared
  // activeTamperingAuthorized confirmation). See coupon-abuse-test.ts and
  // production-safety-guard.ts's 'authorized_coupon_abuse_test' purpose.
  'PAYMENT_COUPON_ABUSE_TEST',
  // Bounded (fixed, non-configurable, small) concurrent-request TOCTOU probe
  // against a one-time-use coupon/cart endpoint; deliberately not a load
  // test. Gated the same way as PAYMENT_ACTIVE_TAMPERING (shared
  // activeTamperingAuthorized confirmation). See race-condition-tests.ts and
  // production-safety-guard.ts's 'authorized_race_condition_test' purpose.
  'PAYMENT_RACE_CONDITION_TEST',
  // GraphQL authorization-boundary tests (cross-tenant BOLA + BFLA) via the
  // synthetic Account A/B test identities, using admin-supplied GraphQL
  // operation bodies (never guessed/generated). A read-only (query)
  // operation runs as a SAFE_ACTIVE check; an operation the admin flags as a
  // mutation only ever runs when mutatingAuthzTestsAuthorized is also true
  // (same two-flag gating as MUTATING_AUTHZ_TESTS). See
  // graphql-authz-tests.ts and production-safety-guard.ts's
  // 'graphql_authz_query_test' / 'authorized_graphql_mutating_authz_test'
  // purposes.
  'API_GRAPHQL_AUTHZ_TESTS',
  // Bounded (fixed, non-configurable, 12-request) GET burst against at most
  // 2 discovered endpoints to observe whether 429/Retry-After throttling
  // kicks in, each followed by a backoff pause. A behavior observation, not
  // a load test. See api-rate-limit-probe.ts.
  'API_RATE_LIMIT_PROBE_SAFE',
  // Passive SRI check: flags cross-origin <script>/<link rel=stylesheet>
  // resources with no integrity attribute. Read-only, single homepage fetch.
  'SRI_CHECK_SAFE',
  // Magecart-style script-change monitoring: compares this run's script
  // inventory against the previous completed run's stored baseline for the
  // same request. Read-only; never fetches third-party script content.
  // See script-change-monitor.ts.
  'SCRIPT_CHANGE_MONITOR_SAFE',
  // Dependency/CVE matching for identifiable client-side JS libraries via
  // OSV.dev's public API, capped at 20 lookups per scan. Read-only; the OSV
  // lookup is the tool's own research request, not a request to the target.
  // See dependency-cve-check.ts.
  'DEPENDENCY_CVE_CHECK_SAFE',
  // Passive technology fingerprinting: single homepage fetch, identifies the
  // stack from response headers, Set-Cookie names, meta generator and body
  // signatures, and flags disclosed version banners. See tech-fingerprint.ts.
  'TECH_FINGERPRINT_SAFE',
  // Passive subdomain enumeration via Certificate Transparency logs (crt.sh),
  // capped at 100 names with a bounded DNS-resolution confirmation. Never
  // HTTP-probes a discovered subdomain; the crt.sh lookup is the tool's own
  // research request, not a request to the target. See subdomain-enum.ts.
  'SUBDOMAIN_ENUM_SAFE',
  // Stored (persistent) XSS verification: submits ONE inert, non-executing
  // canary to an admin-configured write surface (profile/comment/search) and,
  // on a separate later GET to the configured view surface, checks whether the
  // canary's raw HTML delimiters survived unescaped. SAFE_ACTIVE: like
  // FILE_UPLOAD_PROBE_SAFE it writes a benign value under a plain tag (no
  // activeTamperingAuthorized), but every write goes through
  // production-safety-guard's 'stored_xss_probe' purpose, which hard-blocks
  // checkout/payment/order/account-deletion paths. Never guesses a surface —
  // NOT_TESTED unless the submit/view paths and field name are configured.
  // See stored-xss.ts.
  'STORED_XSS_SAFE',
  // Active clickjacking confirmation: loads the target homepage inside a
  // cross-origin iframe in a real headless browser and observes whether the
  // frame actually renders (framing allowed) or is blocked by
  // X-Frame-Options / CSP frame-ancestors. SAFE_ACTIVE, read-only: a single
  // GET-equivalent navigation, no interaction, no form submission. See
  // clickjacking-active.ts.
  'CLICKJACKING_ACTIVE_SAFE',
  // Refund-logic abuse probe: against an admin-configured refund-REQUEST
  // endpoint and test order reference, checks over-amount acceptance and
  // non-idempotent double-refund acceptance. State-changing in principle, so
  // gated the same way as PAYMENT_ACTIVE_TAMPERING (shared
  // activeTamperingAuthorized confirmation). production-safety-guard's
  // 'authorized_refund_abuse_test' purpose permits ONLY a refund/return/rma
  // request path and hard-blocks every checkout/charge/capture/payment path.
  // See refund-abuse-test.ts.
  'PAYMENT_REFUND_ABUSE_TEST',
  // Workflow / step-order bypass probe: sends ONE request to an admin-
  // configured later-stage workflow step without its prerequisites and checks
  // whether the server accepts it (missing server-side state enforcement).
  // State-changing in principle, so gated the same way as
  // PAYMENT_ACTIVE_TAMPERING (shared activeTamperingAuthorized confirmation).
  // production-safety-guard's 'authorized_workflow_bypass_test' purpose
  // hard-blocks pay/charge/capture/refund/void/settle paths no matter what.
  // See workflow-bypass-test.ts.
  'WORKFLOW_BYPASS_TEST',
];
