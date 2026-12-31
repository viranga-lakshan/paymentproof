import type { ApiAuthzStoredConfig } from './website-config';
import { applyCoupon, buildCouponPolicyAndHeaders, discountApplied, type CouponFinding } from './coupon-abuse-test';
import { resolveApprovedApiUrl, redactedPath } from './api-authz-live';

/**
 * Fixed, intentionally small concurrency for TOCTOU detection. This is never
 * a load test: a handful of simultaneous requests is enough to reveal a
 * missing lock/transaction around a one-time-use resource. It is a hardcoded
 * constant (not admin-configurable) precisely so it can never be cranked
 * into a flood.
 */
const RACE_CONCURRENCY = 3;

/**
 * Bounded concurrent-request TOCTOU test: fires RACE_CONCURRENCY (3)
 * simultaneous requests applying the same admin-confirmed coupon code to the
 * same cart/coupon-apply endpoint, and checks whether more than one request
 * observed the discount being applied -- evidence of a missing lock/
 * transaction around a one-time-use resource. Explicitly not a load test or
 * DoS attempt. State-changing in principle, so this is gated identically to
 * the active cart-tampering module: the worker only ever calls this with
 * activeTamperingAuthorized=true when BOTH the PAYMENT_RACE_CONDITION_TEST
 * module tag AND the website's shared activeTamperingAuthorized confirmation
 * are present (same flag, same risk class as PAYMENT_ACTIVE_TAMPERING).
 * ProductionSafetyGuard additionally only ever allows a cart/basket/
 * coupon-apply path and hard-blocks checkout/payment/webhook/refund
 * regardless of authorization.
 */
export async function runRaceConditionTests(input: {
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
      module: 'race_condition_tests',
      summary: 'Race-condition test NOT_TESTED: per-website activeTamperingAuthorized confirmation was not granted.',
      scopeNote: 'No requests were sent.',
      requestsSent: 0,
      tested: [],
      findings: [],
    };
  }
  if (!input.couponApplyPath || !input.couponTestCode) {
    return {
      module: 'race_condition_tests',
      summary: 'Race-condition test NOT_TESTED: no couponApplyPath/couponTestCode configured.',
      scopeNote: 'This assessment never guesses a one-time-use endpoint or code; configure both to enable it.',
      requestsSent: 0,
      tested: [],
      findings: [
        {
          code: 'RACE_CONDITION_ENDPOINT_NOT_CONFIGURED',
          title: 'Race-condition test was not run',
          severity: 'INFORMATIONAL',
          confidence: 'HIGH',
          classification: 'INFORMATIONAL',
          description: 'No couponApplyPath and/or couponTestCode was configured. This assessment never guesses a one-time-use endpoint or redeemable code.',
          recommendation: 'Configure a coupon/cart-apply endpoint and an admin-confirmed valid test coupon code to enable this check.',
          evidence: {},
        },
      ],
    };
  }

  const findings: CouponFinding[] = [];
  const { base, policy, headers } = buildCouponPolicyAndHeaders(input);
  const url = resolveApprovedApiUrl(base, input.couponApplyPath, input.approvedScope);
  const fieldName = input.couponCodeFieldName || 'couponCode';

  let results: Array<{ status: number; applied: boolean }> = [];
  let requestError: string | undefined;
  try {
    const settled = await Promise.all(
      Array.from({ length: RACE_CONCURRENCY }, () => applyCoupon(url, policy, headers, fieldName, input.couponTestCode!, 'authorized_race_condition_test')),
    );
    results = settled.map((r) => ({ status: r.status, applied: r.status >= 200 && r.status < 300 && discountApplied(r.bodyJson) }));
  } catch (err) {
    requestError = err instanceof Error ? err.message.slice(0, 200) : 'request failed';
  }

  const requestsSent = results.length;
  const appliedCount = results.filter((r) => r.applied).length;
  const tested: Array<Record<string, unknown>> = [
    { check: 'concurrent_redemption', concurrency: RACE_CONCURRENCY, statuses: results.map((r) => r.status), appliedCount, ...(requestError ? { error: requestError } : {}) },
  ];

  if (appliedCount > 1) {
    findings.push({
      code: 'COUPON_RACE_CONDITION_CONFIRMED',
      title: 'Concurrent requests allowed the same coupon to be applied more than once',
      severity: 'HIGH',
      confidence: 'MEDIUM',
      classification: 'CONFIRMED',
      endpoint: redactedPath(input.couponApplyPath),
      method: 'POST',
      description: `${RACE_CONCURRENCY} simultaneous requests applied the same coupon code to ${redactedPath(input.couponApplyPath)}; ${appliedCount} of them observed the discount being applied, indicating the endpoint does not atomically check-and-mark the code as used.`,
      recommendation: 'Serialize coupon redemption per cart/order with a database-level lock or unique constraint, so only one concurrent request can observe and apply the discount.',
      evidence: { concurrency: RACE_CONCURRENCY, appliedCount, statuses: results.map((r) => r.status) },
    });
  }

  return {
    module: 'race_condition_tests',
    summary: appliedCount > 1
      ? `Race-condition test confirmed a TOCTOU flaw: ${appliedCount}/${RACE_CONCURRENCY} concurrent requests applied the same coupon.`
      : 'Race-condition test completed; no concurrent double-application was observed.',
    scopeNote: `Fired a fixed, bounded ${RACE_CONCURRENCY} concurrent requests (never configurable, never a load test) at the configured cart/coupon-apply endpoint using the admin-confirmed test code; checkout and payment were never reached. Requests sent: ${requestsSent}.`,
    requestsSent,
    tested,
    findings,
  };
}
