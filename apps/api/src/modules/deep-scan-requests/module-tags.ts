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
];
