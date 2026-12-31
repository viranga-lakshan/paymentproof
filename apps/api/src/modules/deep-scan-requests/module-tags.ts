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
];
