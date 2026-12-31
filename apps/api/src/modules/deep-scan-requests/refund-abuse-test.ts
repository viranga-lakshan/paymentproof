import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { isLabHostAllowed } from '../../lib/network';
import { assertSafeProductionRequest, buildAuthHeadersForIdentity, redactSensitiveText } from './production-safety-guard';
import { redactedPath, resolveApprovedApiUrl } from './api-authz-live';
import type { ApiAuthzStoredConfig } from './website-config';

export type RefundFinding = {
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

type RefundResult = { status: number; accepted: boolean; isJson: boolean };

const REFUND_ACCEPTED_BOOLEAN_KEY_RE = /^(success|ok|refunded|accepted|processed|valid|approved)$/i;
const REFUND_ID_KEY_RE = /^(refundId|refund_id|refundReference|refund_reference|id)$/i;

/** Bounded, depth-limited detection of a success/refund-accepted signal in a parsed refund-request response. */
function refundAccepted(value: unknown, depth = 0): boolean {
  if (depth > 5 || !value || typeof value !== 'object') return false;
  if (Array.isArray(value)) return value.slice(0, 20).some((item) => refundAccepted(item, depth + 1));
  for (const [key, v] of Object.entries(value as Record<string, unknown>).slice(0, 60)) {
    if (REFUND_ACCEPTED_BOOLEAN_KEY_RE.test(key) && v === true) return true;
    if (REFUND_ID_KEY_RE.test(key) && (typeof v === 'string' || typeof v === 'number') && String(v).length > 0) return true;
    if (v && typeof v === 'object' && refundAccepted(v, depth + 1)) return true;
  }
  return false;
}

async function requestRefund(
  url: URL,
  policy: NetworkPolicy,
  headers: Record<string, string>,
  body: Record<string, unknown>,
): Promise<RefundResult> {
  assertSafeProductionRequest(url.pathname + url.search, 'POST', { purpose: 'authorized_refund_abuse_test' });
  const res = await safeFetch(url.toString(), policy, {
    method: 'POST',
    timeoutMs: 8_000,
    maxBytes: 32 * 1024,
    maxRedirects: 0,
    followRedirects: false,
    headers: { 'content-type': 'application/json', accept: 'application/json', ...headers },
    body: JSON.stringify(body),
  });
  const bodyText = res.body.toString('utf8');
  let parsed: unknown = null;
  let isJson = false;
  try {
    parsed = JSON.parse(bodyText);
    isJson = true;
  } catch {
    isJson = false;
  }
  const twoXx = res.status >= 200 && res.status < 300;
  return { status: res.status, accepted: twoXx && (isJson ? refundAccepted(parsed) : true), isJson };
}

/**
 * Bounded refund-logic abuse test against an admin-configured refund/return/RMA
 * REQUEST endpoint and a synthetic test order reference. Checks two classic
 * refund business-logic flaws:
 *   1. Over-amount: a refund request whose amount exceeds the authoritative
 *      order total is accepted (missing server-side amount validation).
 *   2. Double-request: the same refund request is accepted more than once
 *      (missing refund idempotency).
 *
 * State-changing in principle, so gated IDENTICALLY to active cart tampering:
 * the worker only ever calls this when BOTH the PAYMENT_REFUND_ABUSE_TEST tag
 * AND the website's shared activeTamperingAuthorized confirmation are present.
 * ProductionSafetyGuard's 'authorized_refund_abuse_test' purpose additionally
 * permits ONLY a refund/return/RMA request path and hard-blocks every
 * checkout/charge/capture/pay path, regardless of authorization. Judged by the
 * HTTP response only; it never observes a real payout side effect, so amount/
 * acceptance findings are reported honestly as CONFIRMED only when the HTTP
 * acceptance signal is unambiguous and POTENTIAL otherwise.
 */
export async function runRefundAbuseTest(input: {
  baseUrl: string;
  approvedScope: string[];
  refundRequestPath?: string;
  refundTestOrderReference?: string;
  refundOrderFieldName?: string;
  refundAmountFieldName?: string;
  refundOrderTotal?: number;
  authConfig?: ApiAuthzStoredConfig | null;
  activeTamperingAuthorized: boolean;
}): Promise<{
  module: string;
  summary: string;
  scopeNote: string;
  requestsSent: number;
  tested: Array<Record<string, unknown>>;
  findings: RefundFinding[];
}> {
  if (!input.activeTamperingAuthorized) {
    return {
      module: 'refund_abuse_test',
      summary: 'Refund abuse test NOT_TESTED: per-website activeTamperingAuthorized confirmation was not granted.',
      scopeNote: 'No requests were sent.',
      requestsSent: 0,
      tested: [],
      findings: [],
    };
  }
  if (!input.refundRequestPath || !input.refundTestOrderReference) {
    return {
      module: 'refund_abuse_test',
      summary: 'Refund abuse test NOT_TESTED: no refundRequestPath/refundTestOrderReference configured.',
      scopeNote: 'This assessment never guesses a refund endpoint or order reference; configure both to enable it.',
      requestsSent: 0,
      tested: [],
      findings: [
        {
          code: 'REFUND_ENDPOINT_NOT_CONFIGURED',
          title: 'Refund-logic abuse test was not run',
          severity: 'INFORMATIONAL',
          confidence: 'HIGH',
          classification: 'INFORMATIONAL',
          description: 'No refundRequestPath and/or refundTestOrderReference was configured. This assessment never guesses a refund endpoint or a refundable order reference.',
          recommendation: 'Configure a refund/return/RMA request endpoint and a synthetic test order reference to enable this check.',
          evidence: {},
        },
      ],
    };
  }

  const findings: RefundFinding[] = [];
  const tested: Array<Record<string, unknown>> = [];
  let requestsSent = 0;
  const base = new URL(input.baseUrl);
  const policy: NetworkPolicy = { allowedHostPatterns: input.approvedScope, allowPrivateNetworks: isLabHostAllowed(base.hostname) };
  const headers = input.authConfig ? buildAuthHeadersForIdentity(input.authConfig, 'A') : {};
  const url = resolveApprovedApiUrl(base, input.refundRequestPath, input.approvedScope);
  const orderField = input.refundOrderFieldName || 'orderId';
  const amountField = input.refundAmountFieldName || 'amount';
  const redacted = redactedPath(input.refundRequestPath);

  // --- Check 1: over-amount refund (only if the order total is known) ---
  if (typeof input.refundOrderTotal === 'number' && input.refundOrderTotal > 0) {
    const overAmount = Math.round((input.refundOrderTotal + Math.max(1, input.refundOrderTotal)) * 100) / 100;
    try {
      const res = await requestRefund(url, policy, headers, {
        [orderField]: input.refundTestOrderReference,
        [amountField]: overAmount,
      });
      requestsSent += 1;
      tested.push({ check: 'over_amount', status: res.status, accepted: res.accepted, requestedAmount: overAmount, orderTotal: input.refundOrderTotal });
      if (res.accepted) {
        findings.push({
          code: 'REFUND_AMOUNT_NOT_VALIDATED',
          title: 'Refund request exceeding the order total was accepted',
          severity: 'HIGH',
          confidence: res.isJson ? 'HIGH' : 'MEDIUM',
          classification: res.isJson ? 'CONFIRMED' : 'POTENTIAL',
          endpoint: redacted,
          method: 'POST',
          description: `A refund request for ${overAmount} (greater than the authoritative order total ${input.refundOrderTotal}) returned an acceptance response (HTTP ${res.status}). The server does not validate the refund amount against the captured payment.`,
          recommendation: 'Recompute the maximum refundable amount server-side from the captured-payment record and reject any refund exceeding the remaining refundable balance.',
          evidence: { status: res.status, requestedAmount: overAmount, orderTotal: input.refundOrderTotal },
        });
      }
    } catch (err) {
      tested.push({ check: 'over_amount', error: redactSensitiveText(err instanceof Error ? err.message.slice(0, 200) : 'request failed') });
    }
  } else {
    tested.push({ check: 'over_amount', skipped: 'refundOrderTotal not configured' });
  }

  // --- Check 2: double (non-idempotent) refund request ---
  const validAmount = typeof input.refundOrderTotal === 'number' && input.refundOrderTotal > 0
    ? Math.round((input.refundOrderTotal / 2) * 100) / 100
    : 1;
  try {
    const body = { [orderField]: input.refundTestOrderReference, [amountField]: validAmount };
    const first = await requestRefund(url, policy, headers, body);
    requestsSent += 1;
    const second = await requestRefund(url, policy, headers, body);
    requestsSent += 1;
    tested.push({ check: 'double_request', firstStatus: first.status, firstAccepted: first.accepted, secondStatus: second.status, secondAccepted: second.accepted });
    if (first.accepted && second.accepted) {
      findings.push({
        code: 'REFUND_DOUBLE_REQUEST_ACCEPTED',
        title: 'The same refund request was accepted twice',
        severity: 'HIGH',
        confidence: first.isJson && second.isJson ? 'HIGH' : 'MEDIUM',
        classification: first.isJson && second.isJson ? 'CONFIRMED' : 'POTENTIAL',
        endpoint: redacted,
        method: 'POST',
        description: `The same refund request for order reference (redacted) was submitted twice and accepted both times (HTTP ${first.status} then ${second.status}). The refund endpoint is not idempotent.`,
        recommendation: 'Enforce refund idempotency keyed by order/payment plus a client idempotency key; track issued refunds against the captured amount and reject duplicates atomically.',
        evidence: { firstStatus: first.status, secondStatus: second.status },
      });
    } else if (first.accepted && second.status >= 200 && second.status < 300) {
      findings.push({
        code: 'REFUND_REQUEST_ACCEPTED_POTENTIAL',
        title: 'A repeat refund request returned success but a second payout could not be confirmed',
        severity: 'MEDIUM',
        confidence: 'LOW',
        classification: 'POTENTIAL',
        endpoint: redacted,
        method: 'POST',
        description: `A repeat refund request to ${redacted} returned a 2xx response (HTTP ${second.status}), but a second accepted refund could not be confirmed from the response body.`,
        recommendation: 'Manually verify refund idempotency against the authoritative payment record; a 2xx to a duplicate refund request is itself a warning sign.',
        evidence: { firstStatus: first.status, secondStatus: second.status },
      });
    }
  } catch (err) {
    tested.push({ check: 'double_request', error: redactSensitiveText(err instanceof Error ? err.message.slice(0, 200) : 'request failed') });
  }

  return {
    module: 'refund_abuse_test',
    summary: findings.some((f) => f.classification === 'CONFIRMED')
      ? 'Refund abuse test confirmed a refund business-logic flaw (over-amount or non-idempotent refund).'
      : findings.some((f) => f.classification === 'POTENTIAL')
        ? 'Refund abuse test flagged a potential refund business-logic issue for manual review.'
        : 'Refund abuse test completed; no over-amount or double-refund acceptance was observed.',
    scopeNote: `Only the admin-configured refund/return/RMA request endpoint was targeted, with a synthetic test order reference; checkout, charge and capture paths were hard-blocked. Requests sent: ${requestsSent}.`,
    requestsSent,
    tested,
    findings,
  };
}
