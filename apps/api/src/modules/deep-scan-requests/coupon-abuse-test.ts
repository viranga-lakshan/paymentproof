import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { isLabHostAllowed } from '../../lib/network';
import { assertSafeProductionRequest, buildAuthHeadersForIdentity, redactSensitiveText } from './production-safety-guard';
import { redactedPath, resolveApprovedApiUrl } from './api-authz-live';
import type { ApiAuthzStoredConfig } from './website-config';

export type CouponFinding = {
  code: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  classification: 'CONFIRMED' | 'POTENTIAL' | 'INFORMATIONAL';
  endpoint?: string;
  method?: string;
  description: string;
  recommendation: string;
  evidence: Record<string, unknown>;
};

export type CouponApplyResult = { status: number; bodyText: string; bodyJson: unknown; isJson: boolean };

const DISCOUNT_APPLIED_BOOLEAN_KEY_RE = /^(applied|success|valid|isValid|couponApplied|discountApplied)$/i;
const DISCOUNT_AMOUNT_KEY_RE = /^(discount|discountAmount|discount_amount|couponValue|coupon_value)$/i;

/** Bounded, depth-limited search for a truthy "applied/success" flag or a positive discount amount anywhere in a parsed coupon-apply response. */
export function discountApplied(value: unknown, depth = 0): boolean {
  if (depth > 5 || !value || typeof value !== 'object') return false;
  if (Array.isArray(value)) return value.slice(0, 20).some((item) => discountApplied(item, depth + 1));
  for (const [key, v] of Object.entries(value as Record<string, unknown>).slice(0, 60)) {
    if (DISCOUNT_APPLIED_BOOLEAN_KEY_RE.test(key) && v === true) return true;
    if (DISCOUNT_AMOUNT_KEY_RE.test(key) && typeof v === 'number' && v > 0) return true;
    if (v && typeof v === 'object' && discountApplied(v, depth + 1)) return true;
  }
  return false;
}

/** Sends a single bounded coupon-apply request to the configured endpoint, gated by the authorized_coupon_abuse_test purpose. */
export async function applyCoupon(
  url: URL,
  policy: NetworkPolicy,
  headers: Record<string, string>,
  fieldName: string,
  code: string,
  purpose: 'authorized_coupon_abuse_test' | 'authorized_race_condition_test' = 'authorized_coupon_abuse_test',
): Promise<CouponApplyResult> {
  assertSafeProductionRequest(url.pathname + url.search, 'POST', { purpose });
  const res = await safeFetch(url.toString(), policy, {
    method: 'POST',
    timeoutMs: 8_000,
    maxBytes: 32 * 1024,
    maxRedirects: 0,
    followRedirects: false,
    headers: { 'content-type': 'application/json', accept: 'application/json', ...headers },
    body: JSON.stringify({ [fieldName]: code }),
  });
  const bodyText = res.body.toString('utf8');
  let bodyJson: unknown = null;
  let isJson = false;
  try {
    bodyJson = JSON.parse(bodyText);
    isJson = true;
  } catch {
    isJson = false;
  }
  return { status: res.status, bodyText: redactSensitiveText(bodyText), bodyJson, isJson };
}

export function buildCouponPolicyAndHeaders(input: {
  baseUrl: string;
  approvedScope: string[];
  authConfig?: ApiAuthzStoredConfig | null;
}): { base: URL; policy: NetworkPolicy; headers: Record<string, string> } {
  const base = new URL(input.baseUrl);
  const policy: NetworkPolicy = { allowedHostPatterns: input.approvedScope, allowPrivateNetworks: isLabHostAllowed(base.hostname) };
  const headers = input.authConfig ? buildAuthHeadersForIdentity(input.authConfig, 'A') : {};
  return { base, policy, headers };
}

/**
 * Bounded coupon/discount double-redemption test: resends the exact same,
 * admin-confirmed coupon code to the cart/coupon-apply endpoint twice
 * (sequentially) and checks, via the response body, whether the discount
 * was applied both times. Never reaches checkout or payment. State-changing
 * in principle (applying a coupon mutates cart state), so this is gated
 * identically to the active cart-tampering module: the worker only ever
 * calls this with activeTamperingAuthorized=true when BOTH the
 * PAYMENT_COUPON_ABUSE_TEST module tag AND the website's shared
 * activeTamperingAuthorized confirmation are present (same flag, same risk
 * class as PAYMENT_ACTIVE_TAMPERING). ProductionSafetyGuard additionally
 * only ever allows a cart/basket/coupon-apply path and hard-blocks
 * checkout/payment/webhook/refund regardless of authorization.
 */
export async function runCouponAbuseTest(input: {
  baseUrl: string;
  approvedScope: string[];
  couponApplyPath?: string;
  couponTestCode?: string;
  couponCodeFieldName?: string;
  authConfig?: ApiAuthzStoredConfig | null;
  activeTamperingAuthorized: boolean;
}): Promise<{
  module: string;
  summary: string;
  scopeNote: string;
  requestsSent: number;
  tested: Array<Record<string, unknown>>;
  findings: CouponFinding[];
}> {
  if (!input.activeTamperingAuthorized) {
    return {
      module: 'coupon_abuse_test',
      summary: 'Coupon abuse test NOT_TESTED: per-website activeTamperingAuthorized confirmation was not granted.',
      scopeNote: 'No requests were sent.',
      requestsSent: 0,
      tested: [],
      findings: [],
    };
  }
  if (!input.couponApplyPath || !input.couponTestCode) {
    return {
      module: 'coupon_abuse_test',
      summary: 'Coupon abuse test NOT_TESTED: no couponApplyPath/couponTestCode configured.',
      scopeNote: 'This assessment never guesses a coupon endpoint or code; configure both to enable it.',
      requestsSent: 0,
      tested: [],
      findings: [
        {
          code: 'COUPON_ENDPOINT_NOT_CONFIGURED',
          title: 'Coupon double-redemption test was not run',
          severity: 'INFORMATIONAL',
          confidence: 'HIGH',
          classification: 'INFORMATIONAL',
          description: 'No couponApplyPath and/or couponTestCode was configured. This assessment never guesses a redeemable coupon code or endpoint.',
          recommendation: 'Configure a coupon/cart-apply endpoint and an admin-confirmed valid test coupon code to enable this check.',
          evidence: {},
        },
      ],
    };
  }

  const findings: CouponFinding[] = [];
  const tested: Array<Record<string, unknown>> = [];
  let requestsSent = 0;
  const { base, policy, headers } = buildCouponPolicyAndHeaders(input);
  const url = resolveApprovedApiUrl(base, input.couponApplyPath, input.approvedScope);
  const fieldName = input.couponCodeFieldName || 'couponCode';

  try {
    const first = await applyCoupon(url, policy, headers, fieldName, input.couponTestCode);
    requestsSent += 1;
    const second = await applyCoupon(url, policy, headers, fieldName, input.couponTestCode);
    requestsSent += 1;
    const firstApplied = first.status >= 200 && first.status < 300 && discountApplied(first.bodyJson);
    const secondApplied = second.status >= 200 && second.status < 300 && discountApplied(second.bodyJson);
    tested.push({ check: 'double_redemption', firstStatus: first.status, firstApplied, secondStatus: second.status, secondApplied });

    if (firstApplied && secondApplied) {
      findings.push({
        code: 'COUPON_DOUBLE_REDEMPTION_CONFIRMED',
        title: 'Coupon code was successfully applied twice to the same cart',
        severity: 'HIGH',
        confidence: 'HIGH',
        classification: 'CONFIRMED',
        endpoint: redactedPath(input.couponApplyPath),
        method: 'POST',
        description: `The same coupon code was submitted to ${redactedPath(input.couponApplyPath)} twice in sequence, and the response indicated the discount was applied both times (HTTP ${first.status} then ${second.status}).`,
        recommendation: 'Track coupon redemptions per cart/order and reject a second application of the same code, independent of client-side UI state.',
        evidence: { firstStatus: first.status, secondStatus: second.status },
      });
    } else if (firstApplied && second.status >= 200 && second.status < 300) {
      findings.push({
        code: 'COUPON_DOUBLE_REDEMPTION_POTENTIAL',
        title: 'Second coupon application returned success but discount could not be confirmed',
        severity: 'MEDIUM',
        confidence: 'LOW',
        classification: 'POTENTIAL',
        endpoint: redactedPath(input.couponApplyPath),
        method: 'POST',
        description: `The coupon code was applied a second time to ${redactedPath(input.couponApplyPath)} and received a 2xx response (HTTP ${second.status}), but the response body did not clearly indicate a second discount was applied.`,
        recommendation: 'Manually verify the cart total after resubmitting the same coupon code; a 2xx response to a repeat application is itself a warning sign even if this probe could not confirm a second discount.',
        evidence: { firstStatus: first.status, secondStatus: second.status },
      });
    }
  } catch (err) {
    tested.push({ check: 'double_redemption', error: err instanceof Error ? err.message.slice(0, 200) : 'request failed' });
  }

  return {
    module: 'coupon_abuse_test',
    summary: findings.some((f) => f.classification === 'CONFIRMED')
      ? `Coupon abuse test confirmed the same code can be redeemed more than once.`
      : findings.length > 0
        ? 'Coupon abuse test found a potential double-redemption issue.'
        : 'Coupon abuse test completed; the second application of the same code was not confirmed as applied.',
    scopeNote: `Only the admin-confirmed test coupon code was submitted, and only to the configured cart/coupon-apply endpoint; checkout and payment were never reached. Requests sent: ${requestsSent}.`,
    requestsSent,
    tested,
    findings,
  };
}
