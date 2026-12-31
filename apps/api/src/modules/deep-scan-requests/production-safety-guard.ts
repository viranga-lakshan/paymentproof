import { createHash } from 'node:crypto';
import type { ApiAuthzStoredConfig } from './website-config';

export type ProductionRequestClassification =
  | 'SAFE_READ'
  | 'REVIEW_REQUIRED'
  | 'BLOCKED_IN_PRODUCTION'
  | 'UNKNOWN'
  // A real state-changing request, sent only when every one of the following
  // hold: the website's admin-reviewed authorization explicitly enabled the
  // dedicated PAYMENT_ACTIVE_TAMPERING module (same approval workflow as every
  // other module: documents received, manually reviewed, MFA-protected admin
  // action), AND a human operator separately ticked a one-off confirmation
  // that this specific website is a non-production environment where the
  // owner authorized tampering requests. It is never implied by any other
  // flag or environment heuristic.
  | 'AUTHORIZED_ACTIVE_MUTATION'
  // A mutating authorization-boundary probe (cross-tenant write, mass
  // assignment, or privilege escalation attempt) against the synthetic
  // Account A/B test identities. Sent only when the admin-reviewed
  // MUTATING_AUTHZ_TESTS module tag was approved AND a human operator
  // separately ticked mutatingAuthzTestsAuthorized confirming this website is
  // a non-production environment where the owner authorized these probes.
  // Never implied by any other flag.
  | 'AUTHORIZED_MUTATING_AUTHZ_TEST';

export interface SafetyDecision {
  classification: ProductionRequestClassification;
  allowed: boolean;
  reason: string;
  endpoint: string;
  method: string;
}

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

const BLOCKED_PATH_OR_QUERY =
  /\/(checkout|pay|payment|charge|capture|refund|cancel|void|settle|confirm|submit|create|update|delete|remove|destroy|webhook|ipn|callback|logout|signout|sign-out|log-out|reset-password|change-password|place-order|complete-order|process-payment)\b|[?&](action|cmd|op|do)=(create|update|delete|remove|pay|refund|cancel|confirm|submit|logout)/i;

const REVIEW_PATH_OR_QUERY =
  /\/(cart|basket|bag|order|orders|billing|invoice|invoices|subscription|account|profile|session|token)\b/i;

/** Narrower than BLOCKED_PATH_OR_QUERY: keywords that must never be reachable through the login-POST exemption. */
const PAYMENT_OR_STATE_KEYWORDS =
  /\/(checkout|pay|payment|charge|capture|refund|cancel|void|settle|confirm|webhook|ipn|place-order|complete-order|process-payment)\b/i;

const READ_ONLY_INDICATORS =
  /\/(health|status|version|openapi|swagger|api-docs|robots\.txt|sitemap\.xml|products?|catalog|categories|items?|search|graphql|me|profile|account|orders?|payments?|invoices?|cart)\b/i;

/** The only paths an authorized active-tampering probe may ever mutate: pre-checkout cart/basket state. */
const ACTIVE_TAMPERING_ALLOWED_PATH_RE = /\/(cart|basket|bag)s?(\/|\?|$)/i;

/** The only paths an authorized webhook-signature probe may ever target. */
const WEBHOOK_SIGNATURE_PROBE_ALLOWED_PATH_RE = /\/(webhooks?|ipn)\b/i;

/** Hard-blocked keywords for webhook-signature probes, deliberately excluding webhook/ipn themselves (that is the one path this purpose is allowed to touch). */
const OTHER_FINANCIAL_ACTION_KEYWORDS_EXCLUDING_WEBHOOK =
  /\/(checkout|pay|payment|charge|capture|refund|cancel|void|settle|confirm|place-order|complete-order|process-payment)\b/i;

/** The only paths an authorized coupon-abuse or race-condition probe may ever mutate: cart/basket/coupon-apply endpoints. */
const COUPON_OR_RACE_ALLOWED_PATH_RE = /\/(cart|basket|bag)s?(\/|\?|$)|\/(coupons?|promos?|discounts?|vouchers?)(\/|\?|$)/i;

/**
 * Hard-blocked keywords for the SAFE_ACTIVE content-write probes (stored_xss_probe,
 * sqli_post_probe): every PAYMENT_OR_STATE_KEYWORD plus account-destroying/session
 * actions. Content writes (create/update/submit of a profile/comment/review/search)
 * are intentionally NOT blocked — those are the surfaces these probes target.
 */
const WRITE_PROBE_BLOCKED_RE =
  /\/(checkout|pay|payment|charge|capture|refund|cancel|void|settle|confirm|webhook|ipn|place-order|complete-order|process-payment|logout|signout|sign-out|log-out|reset-password|change-password|delete|remove|destroy)\b/i;

/** The only paths an authorized refund-abuse probe may ever target: a refund/return/RMA REQUEST endpoint. */
const REFUND_ABUSE_ALLOWED_PATH_RE = /\/(refunds?|returns?|rma)\b/i;

/** Hard-blocked keywords for refund-abuse probes, deliberately excluding refund/return/rma themselves (the one path this purpose is allowed to touch). */
const REFUND_ABUSE_OTHER_FINANCIAL_RE =
  /\/(checkout|pay|payment|charge|capture|cancel|void|settle|webhook|ipn|place-order|complete-order|process-payment)\b/i;

/** Hard-blocked keywords for workflow-bypass probes: real money-movement/charge actions, independent of authorization. The admin-configured intermediate step path is otherwise permitted. */
const WORKFLOW_FINANCIAL_BLOCKED_RE = /\/(pay|payment|charge|capture|refund|void|settle|webhooks?|ipn)\b/i;

/**
 * Classifies an HTTP request before it is sent to a live production target.
 * Unknown or potentially state-changing requests (including legacy GET routes
 * with side-effect keywords) default to blocked.
 */
export function classifyProductionRequest(
  urlOrPath: string,
  method: string,
  options: { allowReadOnlyGraphqlPost?: boolean; purpose?: string } = {},
): SafetyDecision {
  const upperMethod = method.toUpperCase();
  let pathname = urlOrPath;
  let search = '';
  try {
    const parsed = new URL(urlOrPath, 'https://approved.invalid');
    pathname = parsed.pathname;
    search = parsed.search;
  } catch {
    return {
      classification: 'UNKNOWN',
      allowed: false,
      reason: 'Malformed URL/path defaults to blocked in production.',
      endpoint: urlOrPath,
      method: upperMethod,
    };
  }

  const combined = `${pathname}${search}`;
  const isGraphqlPath = /\/graphql\b/i.test(pathname);

  if (MUTATING_METHODS.has(upperMethod)) {
    if (upperMethod === 'POST' && options.purpose === 'test_account_login') {
      if (PAYMENT_OR_STATE_KEYWORDS.test(combined)) {
        return {
          classification: 'BLOCKED_IN_PRODUCTION',
          allowed: false,
          reason: 'Configured login path overlaps payment/order/state-changing keywords; refusing to treat it as a login endpoint.',
          endpoint: pathname,
          method: upperMethod,
        };
      }
      return {
        classification: 'SAFE_READ',
        allowed: true,
        reason: 'Authorized test-account login (admin-configured path, operator-supplied test credentials) to obtain a fresh session token for read-only checks.',
        endpoint: pathname,
        method: upperMethod,
      };
    }
    if (upperMethod === 'POST' && options.purpose === 'password_reset_request') {
      // Issuing a password-reset token/email is not a destructive mutation of
      // order/payment/account state by itself (it never completes the reset
      // or changes a password). Only ever sent to the admin-configured
      // password-reset endpoint with a synthetic test-account email or a
      // deliberately nonexistent address for enumeration testing — never a
      // real customer or admin account.
      return {
        classification: 'SAFE_READ',
        allowed: true,
        reason: 'Password-reset token-issuance probe against synthetic test-account emails only; never completes the reset or changes a password.',
        endpoint: pathname,
        method: upperMethod,
      };
    }
    if (upperMethod === 'POST' && options.allowReadOnlyGraphqlPost && isGraphqlPath) {
      return {
        classification: 'SAFE_READ',
        allowed: true,
        reason: 'Bounded read-only GraphQL introspection/query check.',
        endpoint: pathname,
        method: upperMethod,
      };
    }
    if (upperMethod === 'POST' && options.purpose === 'graphql_authz_query_test') {
      // Admin-supplied, read-only GraphQL query used to test cross-tenant
      // object/function-level authorization via the synthetic Account A/B
      // test identities. Restricted to the configured GraphQL endpoint path.
      if (!isGraphqlPath) {
        return {
          classification: 'BLOCKED_IN_PRODUCTION',
          allowed: false,
          reason: 'GraphQL authorization-boundary query test is restricted to a configured GraphQL endpoint path.',
          endpoint: pathname,
          method: upperMethod,
        };
      }
      return {
        classification: 'SAFE_READ',
        allowed: true,
        reason: 'Bounded, read-only, admin-supplied GraphQL query used to test authorization boundaries via the synthetic Account A/B test identities.',
        endpoint: pathname,
        method: upperMethod,
      };
    }
    if (upperMethod === 'POST' && options.purpose === 'authorized_graphql_mutating_authz_test') {
      // Reuses the same two-flag authorization as mutating-authz-tests.ts
      // (API_GRAPHQL_AUTHZ_TESTS tag + mutatingAuthzTestsAuthorized), same
      // risk class. Hard floor, independent of authorization: never allowed
      // if the path also carries checkout/payment/webhook/order-finalization
      // keywords, and only ever against the configured GraphQL endpoint.
      if (PAYMENT_OR_STATE_KEYWORDS.test(combined) || BLOCKED_PATH_OR_QUERY.test(combined)) {
        return {
          classification: 'BLOCKED_IN_PRODUCTION',
          allowed: false,
          reason: 'Mutating GraphQL authorization tests are never permitted against checkout, payment, webhook, refund or order-finalization endpoints, regardless of authorization.',
          endpoint: pathname,
          method: upperMethod,
        };
      }
      if (!isGraphqlPath) {
        return {
          classification: 'BLOCKED_IN_PRODUCTION',
          allowed: false,
          reason: 'Mutating GraphQL authorization test is restricted to a configured GraphQL endpoint path.',
          endpoint: pathname,
          method: upperMethod,
        };
      }
      return {
        classification: 'AUTHORIZED_MUTATING_AUTHZ_TEST',
        allowed: true,
        reason: 'Admin-approved API_GRAPHQL_AUTHZ_TESTS module with explicit per-website non-production authorization for an admin-supplied mutating GraphQL operation; sent only against the synthetic Account A/B test identities.',
        endpoint: pathname,
        method: upperMethod,
      };
    }
    if (upperMethod === 'POST' && options.purpose === 'authorized_staging_cart_tampering') {
      // Hard floor, independent of any caller-supplied authorization: never
      // treated as allowed if the path touches checkout/payment/webhook/order
      // finalization keywords, however this request was authorized upstream.
      if (PAYMENT_OR_STATE_KEYWORDS.test(combined) || BLOCKED_PATH_OR_QUERY.test(combined)) {
        return {
          classification: 'BLOCKED_IN_PRODUCTION',
          allowed: false,
          reason: 'Active tampering is never permitted against checkout, payment, webhook, refund or order-finalization endpoints, regardless of authorization.',
          endpoint: pathname,
          method: upperMethod,
        };
      }
      if (!ACTIVE_TAMPERING_ALLOWED_PATH_RE.test(combined)) {
        return {
          classification: 'BLOCKED_IN_PRODUCTION',
          allowed: false,
          reason: 'Active tampering probes are restricted to pre-checkout cart/basket endpoints only.',
          endpoint: pathname,
          method: upperMethod,
        };
      }
      return {
        classification: 'AUTHORIZED_ACTIVE_MUTATION',
        allowed: true,
        reason: 'Admin-approved PAYMENT_ACTIVE_TAMPERING module with explicit per-website non-production authorization; restricted to a pre-checkout cart/basket endpoint.',
        endpoint: pathname,
        method: upperMethod,
      };
    }
    if (upperMethod === 'POST' && options.purpose === 'authorized_webhook_signature_probe') {
      // Reuses the same two-flag authorization as active cart tampering
      // (PAYMENT_WEBHOOK_SECURITY_TESTS tag + activeTamperingAuthorized),
      // same risk class (payment business logic). Hard floor: only ever
      // allowed against a path that actually looks like a webhook/IPN
      // endpoint, and never if it also carries another checkout/payment/
      // charge/capture/refund keyword.
      if (OTHER_FINANCIAL_ACTION_KEYWORDS_EXCLUDING_WEBHOOK.test(combined)) {
        return {
          classification: 'BLOCKED_IN_PRODUCTION',
          allowed: false,
          reason: 'Webhook signature probes are never permitted against checkout, payment, charge, capture, or refund endpoints, regardless of authorization.',
          endpoint: pathname,
          method: upperMethod,
        };
      }
      if (!WEBHOOK_SIGNATURE_PROBE_ALLOWED_PATH_RE.test(combined)) {
        return {
          classification: 'BLOCKED_IN_PRODUCTION',
          allowed: false,
          reason: 'Webhook signature probes are restricted to a configured webhook/IPN endpoint path.',
          endpoint: pathname,
          method: upperMethod,
        };
      }
      return {
        classification: 'AUTHORIZED_ACTIVE_MUTATION',
        allowed: true,
        reason: 'Admin-approved PAYMENT_WEBHOOK_SECURITY_TESTS module with explicit per-website non-production authorization; restricted to a configured webhook/IPN endpoint; only synthetic, module-crafted event payloads are sent.',
        endpoint: pathname,
        method: upperMethod,
      };
    }
    if (upperMethod === 'POST' && (options.purpose === 'authorized_coupon_abuse_test' || options.purpose === 'authorized_race_condition_test')) {
      // Reuses the same two-flag authorization as active cart tampering
      // (PAYMENT_COUPON_ABUSE_TEST / PAYMENT_RACE_CONDITION_TEST tags +
      // activeTamperingAuthorized), same risk class. Hard floor, independent
      // of authorization: never allowed against checkout/payment/charge/
      // capture/refund/webhook paths, and only ever against a cart/basket/
      // coupon-apply endpoint.
      if (PAYMENT_OR_STATE_KEYWORDS.test(combined) || BLOCKED_PATH_OR_QUERY.test(combined)) {
        return {
          classification: 'BLOCKED_IN_PRODUCTION',
          allowed: false,
          reason: 'Coupon-abuse and race-condition probes are never permitted against checkout, payment, webhook, refund, or order-finalization endpoints, regardless of authorization.',
          endpoint: pathname,
          method: upperMethod,
        };
      }
      if (!COUPON_OR_RACE_ALLOWED_PATH_RE.test(combined)) {
        return {
          classification: 'BLOCKED_IN_PRODUCTION',
          allowed: false,
          reason: 'Coupon-abuse and race-condition probes are restricted to a cart/basket/coupon-apply endpoint.',
          endpoint: pathname,
          method: upperMethod,
        };
      }
      return {
        classification: 'AUTHORIZED_ACTIVE_MUTATION',
        allowed: true,
        reason: `Admin-approved ${options.purpose === 'authorized_coupon_abuse_test' ? 'PAYMENT_COUPON_ABUSE_TEST' : 'PAYMENT_RACE_CONDITION_TEST'} module with explicit per-website non-production authorization; restricted to a cart/basket/coupon-apply endpoint.`,
        endpoint: pathname,
        method: upperMethod,
      };
    }
    if (upperMethod === 'POST' && (options.purpose === 'stored_xss_probe' || options.purpose === 'sqli_post_probe')) {
      // SAFE_ACTIVE content-write probes. They write only a benign value
      // (an inert stored-XSS canary, or a bounded SQLi probe string) to an
      // admin-configured content surface. Hard floor, independent of the
      // module tick: never permitted against payment/order/session or
      // account-destroying paths.
      if (WRITE_PROBE_BLOCKED_RE.test(combined)) {
        return {
          classification: 'BLOCKED_IN_PRODUCTION',
          allowed: false,
          reason: 'Content-write probes are never permitted against payment, order, session, or account-destroying endpoints.',
          endpoint: pathname,
          method: upperMethod,
        };
      }
      return {
        classification: 'SAFE_READ',
        allowed: true,
        reason: `Bounded SAFE_ACTIVE ${options.purpose === 'stored_xss_probe' ? 'stored-XSS canary write' : 'SQL-injection POST probe'} to an admin-configured content surface; no payment/order/session mutation.`,
        endpoint: pathname,
        method: upperMethod,
      };
    }
    if (options.purpose === 'authorized_refund_abuse_test') {
      // Reuses the same two-flag authorization as active cart tampering
      // (PAYMENT_REFUND_ABUSE_TEST tag + activeTamperingAuthorized), same risk
      // class. Hard floor, independent of authorization: only ever against a
      // refund/return/RMA REQUEST path, and never if it also carries another
      // checkout/payment/charge/capture path.
      if (REFUND_ABUSE_OTHER_FINANCIAL_RE.test(combined)) {
        return {
          classification: 'BLOCKED_IN_PRODUCTION',
          allowed: false,
          reason: 'Refund-abuse probes are never permitted against checkout, payment, charge, capture, cancel, void, or settle endpoints, regardless of authorization.',
          endpoint: pathname,
          method: upperMethod,
        };
      }
      if (!REFUND_ABUSE_ALLOWED_PATH_RE.test(combined)) {
        return {
          classification: 'BLOCKED_IN_PRODUCTION',
          allowed: false,
          reason: 'Refund-abuse probes are restricted to a configured refund/return/RMA request endpoint.',
          endpoint: pathname,
          method: upperMethod,
        };
      }
      return {
        classification: 'AUTHORIZED_ACTIVE_MUTATION',
        allowed: true,
        reason: 'Admin-approved PAYMENT_REFUND_ABUSE_TEST module with explicit per-website non-production authorization; restricted to a configured refund/return/RMA request endpoint.',
        endpoint: pathname,
        method: upperMethod,
      };
    }
    if (options.purpose === 'authorized_workflow_bypass_test') {
      // Reuses the same two-flag authorization as active cart tampering
      // (WORKFLOW_BYPASS_TEST tag + activeTamperingAuthorized), same risk
      // class. Hard floor, independent of authorization: never permitted
      // against real money-movement/charge actions
      // (pay/charge/capture/refund/void/settle/webhook/ipn). The
      // admin-configured intermediate workflow-step path is otherwise allowed
      // so step-order enforcement can be tested without moving money.
      if (WORKFLOW_FINANCIAL_BLOCKED_RE.test(combined)) {
        return {
          classification: 'BLOCKED_IN_PRODUCTION',
          allowed: false,
          reason: 'Workflow-bypass probes are never permitted against payment, charge, capture, refund, void, settle, or webhook endpoints, regardless of authorization.',
          endpoint: pathname,
          method: upperMethod,
        };
      }
      return {
        classification: 'AUTHORIZED_ACTIVE_MUTATION',
        allowed: true,
        reason: 'Admin-approved WORKFLOW_BYPASS_TEST module with explicit per-website non-production authorization; restricted to the admin-configured intermediate workflow step and hard-blocked from money-movement actions.',
        endpoint: pathname,
        method: upperMethod,
      };
    }
    if (options.purpose === 'authorized_mutating_authz_test') {
      // Hard floor, independent of any caller-supplied authorization: never
      // treated as allowed if the path touches checkout/payment/webhook/order
      // finalization keywords. Mutating authz tests probe access-control
      // boundaries only, never payment/business logic (that is a separate,
      // separately-gated module).
      if (PAYMENT_OR_STATE_KEYWORDS.test(combined) || BLOCKED_PATH_OR_QUERY.test(combined)) {
        return {
          classification: 'BLOCKED_IN_PRODUCTION',
          allowed: false,
          reason: 'Mutating authorization tests are never permitted against checkout, payment, webhook, refund or order-finalization endpoints, regardless of authorization.',
          endpoint: pathname,
          method: upperMethod,
        };
      }
      return {
        classification: 'AUTHORIZED_MUTATING_AUTHZ_TEST',
        allowed: true,
        reason: 'Admin-approved MUTATING_AUTHZ_TESTS module with explicit per-website non-production authorization; sent only against the synthetic Account A/B test identities.',
        endpoint: pathname,
        method: upperMethod,
      };
    }
    return {
      classification: 'BLOCKED_IN_PRODUCTION',
      allowed: false,
      reason: `HTTP ${upperMethod} is blocked in production-safe mode to prevent state or financial changes.`,
      endpoint: pathname,
      method: upperMethod,
    };
  }

  if (upperMethod !== 'GET' && upperMethod !== 'HEAD' && upperMethod !== 'OPTIONS') {
    return {
      classification: 'UNKNOWN',
      allowed: false,
      reason: `Unsupported HTTP method ${upperMethod} defaults to blocked.`,
      endpoint: pathname,
      method: upperMethod,
    };
  }

  if (
    options.purpose === 'checkout_page_read_only' &&
    upperMethod === 'GET' &&
    /^\/checkout\/?$/i.test(pathname) &&
    !search
  ) {
    return {
      classification: 'SAFE_READ',
      allowed: true,
      reason: 'Read-only checkout page inspection; form submission and mutations remain blocked.',
      endpoint: pathname,
      method: upperMethod,
    };
  }

  if (BLOCKED_PATH_OR_QUERY.test(combined)) {
    return {
      classification: 'BLOCKED_IN_PRODUCTION',
      allowed: false,
      reason: 'Path or query contains state-changing payment/order/session action keywords; blocked even on GET.',
      endpoint: pathname,
      method: upperMethod,
    };
  }

  if (options.purpose === 'graphql_discovery' || options.purpose === 'openapi_discovery' || options.purpose === 'public_page_read') {
    return {
      classification: 'SAFE_READ',
      allowed: true,
      reason: `Approved read-only ${options.purpose} probe.`,
      endpoint: pathname,
      method: upperMethod,
    };
  }

  if (options.purpose === 'authenticated_read_only_resource') {
    return {
      classification: 'SAFE_READ',
      allowed: true,
      reason: 'Explicitly scoped read-only GET resource inspection for authorized test account.',
      endpoint: pathname,
      method: upperMethod,
    };
  }

  if (REVIEW_PATH_OR_QUERY.test(combined)) {
    return {
      classification: 'REVIEW_REQUIRED',
      allowed: false,
      reason: 'Endpoint touches cart/order/account state and requires explicit read-only purpose.',
      endpoint: pathname,
      method: upperMethod,
    };
  }

  if (READ_ONLY_INDICATORS.test(combined) || pathname === '/' || /\.(html|js|css|json|xml|txt)$/i.test(pathname)) {
    return {
      classification: 'SAFE_READ',
      allowed: true,
      reason: 'Read-only static, discovery, or catalog endpoint.',
      endpoint: pathname,
      method: upperMethod,
    };
  }

  return {
    classification: 'UNKNOWN',
    allowed: false,
    reason: 'Unknown endpoint behavior defaults to blocked in production.',
    endpoint: pathname,
    method: upperMethod,
  };
}

export function assertSafeProductionRequest(
  urlOrPath: string,
  method: string,
  options: { allowReadOnlyGraphqlPost?: boolean; purpose?: string } = {},
): SafetyDecision {
  const decision = classifyProductionRequest(urlOrPath, method, options);
  if (!decision.allowed) {
    throw new Error(`ProductionSafetyGuard blocked ${decision.method} ${decision.endpoint}: ${decision.reason}`);
  }
  return decision;
}

/**
 * Stops further active requests if consecutive 5xx/timeout anomalies indicate
 * possible operational impact on the live production target.
 */
export class ProductionCircuitBreaker {
  private consecutiveAnomalies = 0;
  private readonly maxConsecutiveAnomalies: number;
  private tripped = false;

  constructor(maxConsecutiveAnomalies = 4) {
    this.maxConsecutiveAnomalies = maxConsecutiveAnomalies;
  }

  recordResponse(status: number): void {
    if (status >= 500 || status === 429) {
      this.consecutiveAnomalies += 1;
      if (this.consecutiveAnomalies >= this.maxConsecutiveAnomalies) {
        this.tripped = true;
      }
      return;
    }
    this.consecutiveAnomalies = 0;
  }

  recordFailure(): void {
    this.consecutiveAnomalies += 1;
    if (this.consecutiveAnomalies >= this.maxConsecutiveAnomalies) {
      this.tripped = true;
    }
  }

  isTripped(): boolean {
    return this.tripped;
  }
}

/**
 * Builds outbound authentication headers for an authorized test identity
 * supporting Bearer/JWT, Session Cookies, API Keys, and Basic Auth.
 */
export function buildAuthHeadersForIdentity(
  cfg: ApiAuthzStoredConfig,
  identity: 'A' | 'B',
): Record<string, string> {
  const baseCustom: Record<string, string> = {};
  for (const [k, v] of Object.entries(cfg.customHeaders ?? {})) {
    const lk = k.trim().toLowerCase();
    if (/^[a-z0-9-]+$/.test(lk) && v) baseCustom[lk] = v.trim();
  }
  const token = identity === 'A' ? cfg.ownerBearerToken : cfg.otherTenantBearerToken;
  const email = identity === 'A' ? cfg.accountAEmail : cfg.accountBEmail;
  const password = identity === 'A' ? cfg.accountAPassword : cfg.accountBPassword;

  if (cfg.authType === 'BASIC' && email && password) {
    const encoded = Buffer.from(`${email}:${password}`, 'utf8').toString('base64');
    return { ...baseCustom, authorization: `Basic ${encoded}` };
  }

  if (!token) return baseCustom;

  if (cfg.authType === 'COOKIE' || (cfg.authType === 'SESSION_LOGIN' && cfg.loginTokenUse !== 'bearer')) {
    const cookieVal = token.includes('=') ? token : `session=${token}`;
    return { ...baseCustom, cookie: cookieVal };
  }

  if (cfg.authType === 'API_KEY') {
    const colonIdx = token.indexOf(':');
    if (colonIdx > 0 && colonIdx < 40 && !token.startsWith('eyJ')) {
      const headerName = token.slice(0, colonIdx).trim().toLowerCase();
      const headerVal = token.slice(colonIdx + 1).trim();
      if (/^[a-z0-9-]+$/.test(headerName) && headerVal) {
        return { ...baseCustom, [headerName]: headerVal };
      }
    }
    return { ...baseCustom, 'x-api-key': token };
  }

  return { ...baseCustom, authorization: token.toLowerCase().startsWith('bearer ') ? token : `Bearer ${token}` };
}

/**
 * Redacts Bearer tokens, JWTs, cookies, passwords, API secrets, and PII
 * before any evidence, header, or body excerpt is stored or rendered.
 */
export function redactSensitiveText(input: string): string {
  return input
    .replace(/(bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi, '$1[REDACTED]')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b/g, '[REDACTED_JWT]')
    .replace(/((?:cookie|set-cookie|authorization|x-api-key|api[_-]?key|csrf[_-]?token|password|secret)\s*[:=]\s*)([^\s;,\r\n"']+)/gi, '$1[REDACTED]')
    .replace(/\b(sk_live|pk_live|rk_live|sk_test|whsec|ghp|AKIA)[A-Za-z0-9_]{8,}\b/g, '$1_[REDACTED]')
    .replace(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, '[REDACTED_EMAIL]')
    .replace(/\b(?:\d[ -]?){13,19}\b/g, (match) => (looksLikeCardNumber(match) ? '[REDACTED_CARD]' : match))
    .slice(0, 1200);
}

export function sha256Hex(value: string | Buffer): string {
  return createHash('sha256').update(value).digest('hex');
}

const SENSITIVE_BODY_KEY_RE =
  /(password|passwd|pwd|token|secret|authorization|auth|cookie|session|api[_-]?key|card|pan|cvv|cvc|cvv2|otp|pin|ssn|ccv|security[_-]?code|ipn|signature)/i;

/** Luhn checksum validation for plausible card-number strings. */
export function isValidLuhn(digits: string): boolean {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = Number(digits[i]);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

/** Detects card-number-shaped values (13-19 digits, optional spaces/dashes) that pass Luhn. */
export function looksLikeCardNumber(value: string): boolean {
  const digits = value.replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(digits)) return false;
  return isValidLuhn(digits);
}

/** Detects CVV/security-code-shaped values (3-4 digits) when the field name hints at it. */
export function looksLikeCvv(key: string, value: string): boolean {
  return /cvv2?|cvc2?|security[_-]?code/i.test(key) && /^\d{3,4}$/.test(value);
}

/** Detects OTP/one-time-code-shaped values when the field name hints at it. */
export function looksLikeOtp(key: string, value: string): boolean {
  return /otp|one[_-]?time|verification[_-]?code|auth[_-]?code|2fa[_-]?code/i.test(key) && /^\d{4,8}$/.test(value);
}

/**
 * Redacts a single scalar value by key-name and value-shape sensitivity
 * signals (card numbers, CVV, OTP, JWTs, bearer tokens, emails). Non-scalar
 * values are returned unchanged (callers should recurse separately).
 */
export function redactSensitiveValue(key: string, value: unknown): unknown {
  if (typeof value !== 'string') return value;
  if (SENSITIVE_BODY_KEY_RE.test(key)) return '[REDACTED]';
  if (looksLikeCardNumber(value)) return '[REDACTED_CARD]';
  if (looksLikeCvv(key, value)) return '[REDACTED]';
  if (looksLikeOtp(key, value)) return '[REDACTED]';
  return redactSensitiveText(value);
}

/**
 * Recursively redacts a parsed JSON value in place (structurally), preserving
 * non-sensitive evidence (product IDs, prices, quantities, totals, currency,
 * order/payment status, etc.) while stripping credentials and PII by both key
 * name and value shape. Bounded depth/breadth to avoid pathological payloads.
 */
export function redactJsonRecursive(value: unknown, depth = 0): unknown {
  if (depth > 6) return '[DEPTH_LIMIT]';
  if (Array.isArray(value)) {
    return value.slice(0, 50).map((item) => redactJsonRecursive(item, depth + 1));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>).slice(0, 80)) {
      if (v && typeof v === 'object') {
        out[k] = redactJsonRecursive(v, depth + 1);
      } else {
        out[k] = redactSensitiveValue(k, v);
      }
    }
    return out;
  }
  if (typeof value === 'string') return redactSensitiveText(value);
  return value;
}

/** Redacts an application/x-www-form-urlencoded body by key-name and value-shape. */
export function redactFormEncodedBody(raw: string): string {
  try {
    const params = new URLSearchParams(raw);
    const out = new URLSearchParams();
    for (const [k, v] of params.entries()) {
      out.set(k, String(redactSensitiveValue(k, v)));
    }
    return out.toString();
  } catch {
    return redactSensitiveText(raw);
  }
}

const BODY_CAPTURE_CONTENT_TYPE_RE = /^(application\/json|application\/x-www-form-urlencoded|multipart\/form-data|text\/plain)/i;
const MAX_RAW_BODY_CHARS = 8_000;
const MAX_SANITIZED_BODY_CHARS = 2_000;

export interface SanitizedBodyCapture {
  sanitizedBody?: string;
  captured: boolean;
  truncated: boolean;
  redactionApplied: boolean;
}

/**
 * Captures and sanitizes an HTTP request/response body for evidence,
 * enforcing content-type allow-listing and strict size limits. JSON bodies
 * are recursively redacted; form-encoded bodies are redacted per field;
 * multipart bodies only ever surface field names, never file contents; other
 * text is passed through generic text redaction. Unsupported content types
 * (binary, images, etc.) are never captured.
 */
export function captureSanitizedBody(rawBody: string | null | undefined, contentType: string): SanitizedBodyCapture {
  if (!rawBody) return { captured: false, truncated: false, redactionApplied: false };
  const ct = contentType.toLowerCase().trim();
  if (!BODY_CAPTURE_CONTENT_TYPE_RE.test(ct)) {
    return { captured: false, truncated: false, redactionApplied: false };
  }
  const rawTruncated = rawBody.length > MAX_RAW_BODY_CHARS;
  const bounded = rawBody.slice(0, MAX_RAW_BODY_CHARS);
  let sanitized: string;
  if (ct.startsWith('application/json')) {
    try {
      sanitized = JSON.stringify(redactJsonRecursive(JSON.parse(bounded)));
    } catch {
      sanitized = redactSensitiveText(bounded);
    }
  } else if (ct.startsWith('application/x-www-form-urlencoded')) {
    sanitized = redactFormEncodedBody(bounded);
  } else if (ct.startsWith('multipart/form-data')) {
    const fieldNames = [...bounded.matchAll(/name="([^"]+)"/g)].map((m) => m[1]!);
    sanitized = fieldNames.length > 0
      ? `multipart/form-data fields: ${[...new Set(fieldNames)].slice(0, 20).join(', ')} (file contents omitted)`
      : 'multipart/form-data (no field names detected; file contents omitted)';
  } else {
    sanitized = redactSensitiveText(bounded);
  }
  const fieldsTruncated = sanitized.length > MAX_SANITIZED_BODY_CHARS;
  sanitized = sanitized.slice(0, MAX_SANITIZED_BODY_CHARS);
  return { sanitizedBody: sanitized, captured: true, truncated: rawTruncated || fieldsTruncated, redactionApplied: true };
}
