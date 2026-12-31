import { randomBytes } from 'node:crypto';
import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { isLabHostAllowed } from '../../lib/network';
import { assertSafeProductionRequest, redactSensitiveText } from './production-safety-guard';
import { redactedPath, resolveApprovedApiUrl } from './api-authz-live';

export type WebhookFinding = {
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

/** Builds a synthetic, clearly test-shaped event payload. Never a real captured webhook body. */
function buildSyntheticWebhookPayload(): string {
  const eventId = `evt_pp_${randomBytes(6).toString('hex')}`;
  const objectId = `pi_pp_${randomBytes(6).toString('hex')}`;
  return JSON.stringify({
    id: eventId,
    type: 'payment_intent.succeeded',
    created: Math.floor(Date.now() / 1000),
    livemode: false,
    data: { object: { id: objectId, amount: 100, currency: 'usd', status: 'succeeded' } },
  });
}

async function sendWebhookProbe(
  url: URL,
  policy: NetworkPolicy,
  extraHeaders: Record<string, string>,
  body: string,
): Promise<{ status: number; bodyText: string }> {
  assertSafeProductionRequest(url.pathname + url.search, 'POST', { purpose: 'authorized_webhook_signature_probe' });
  const res = await safeFetch(url.toString(), policy, {
    method: 'POST',
    timeoutMs: 8_000,
    maxBytes: 16 * 1024,
    maxRedirects: 0,
    followRedirects: false,
    headers: { 'content-type': 'application/json', ...extraHeaders },
    body,
  });
  return { status: res.status, bodyText: redactSensitiveText(res.body.toString('utf8')) };
}

/**
 * Webhook signature + replay acceptance tests. Sends only synthetic,
 * module-crafted event payloads (never a real captured webhook body) to the
 * target's own configured webhook endpoint, and judges each probe only by
 * HTTP-layer acceptance (2xx) vs. rejection at the signature-verification
 * layer (4xx) -- it never relies on observing a real order/fulfilment side
 * effect as the success signal, so every finding here is at most POTENTIAL,
 * never CONFIRMED.
 *
 * State-changing in principle (an accepted forged event could in theory be
 * processed by the target), so this is gated identically to the active
 * cart-tampering module: the worker only ever calls this with
 * activeTamperingAuthorized=true when BOTH the PAYMENT_WEBHOOK_SECURITY_TESTS
 * module tag AND the website's shared activeTamperingAuthorized confirmation
 * are present (same flag, same risk class as PAYMENT_ACTIVE_TAMPERING).
 * ProductionSafetyGuard additionally only ever allows a path matching
 * webhook(s)/ipn, and hard-blocks checkout/payment/charge/capture/refund
 * regardless of authorization.
 */
export async function runWebhookSecurityTests(input: {
  baseUrl: string;
  approvedScope: string[];
  webhookEndpointPath?: string;
  webhookSignatureHeaderName?: string;
  activeTamperingAuthorized: boolean;
}): Promise<{
  module: string;
  summary: string;
  scopeNote: string;
  requestsSent: number;
  tested: Array<Record<string, unknown>>;
  findings: WebhookFinding[];
}> {
  if (!input.activeTamperingAuthorized) {
    return {
      module: 'webhook_security_tests',
      summary: 'Webhook security tests NOT_TESTED: per-website activeTamperingAuthorized confirmation was not granted.',
      scopeNote: 'No requests were sent.',
      requestsSent: 0,
      tested: [],
      findings: [],
    };
  }
  if (!input.webhookEndpointPath) {
    return {
      module: 'webhook_security_tests',
      summary: 'Webhook security tests NOT_TESTED: no webhookEndpointPath configured.',
      scopeNote: 'This assessment never guesses a webhook endpoint; configure webhookEndpointPath to enable it.',
      requestsSent: 0,
      tested: [],
      findings: [
        {
          code: 'WEBHOOK_ENDPOINT_NOT_CONFIGURED',
          title: 'Webhook signature/replay tests were not run',
          severity: 'INFORMATIONAL',
          confidence: 'HIGH',
          classification: 'INFORMATIONAL',
          description: 'No webhookEndpointPath was configured. This assessment never guesses a webhook endpoint to probe.',
          recommendation: "Configure the target's webhook endpoint path to enable signature/replay acceptance testing.",
          evidence: {},
        },
      ],
    };
  }

  const findings: WebhookFinding[] = [];
  const tested: Array<Record<string, unknown>> = [];
  let requestsSent = 0;

  const base = new URL(input.baseUrl);
  const policy: NetworkPolicy = { allowedHostPatterns: input.approvedScope, allowPrivateNetworks: isLabHostAllowed(base.hostname) };
  const url = resolveApprovedApiUrl(base, input.webhookEndpointPath, input.approvedScope);
  const sigHeaderName = (input.webhookSignatureHeaderName || 'x-webhook-signature').toLowerCase();
  const payload = buildSyntheticWebhookPayload();

  // 1. No signature header at all.
  try {
    const res = await sendWebhookProbe(url, policy, {}, payload);
    requestsSent += 1;
    tested.push({ check: 'no_signature', status: res.status });
    if (res.status >= 200 && res.status < 300) {
      findings.push({
        code: 'WEBHOOK_NO_SIGNATURE_ACCEPTED',
        title: 'Webhook endpoint accepted a request with no signature header',
        severity: 'CRITICAL',
        confidence: 'MEDIUM',
        classification: 'POTENTIAL',
        endpoint: redactedPath(input.webhookEndpointPath),
        method: 'POST',
        description: `A synthetic, module-crafted event payload was POSTed to ${redactedPath(input.webhookEndpointPath)} with no signature header at all, and the endpoint responded HTTP ${res.status} instead of rejecting it before any signature check.`,
        recommendation: 'Reject any webhook request missing its provider signature header before any business logic runs.',
        evidence: { status: res.status, reversalGuidance: 'Only a synthetic test event was sent; no real order/payment side effect should have occurred, but review the endpoint logs for this request.' },
      });
    }
  } catch (err) {
    tested.push({ check: 'no_signature', error: err instanceof Error ? err.message.slice(0, 200) : 'request failed' });
  }

  // 2. Invalid/forged signature.
  try {
    const fakeSig = `t=${Math.floor(Date.now() / 1000)},v1=${randomBytes(32).toString('hex')}`;
    const res = await sendWebhookProbe(url, policy, { [sigHeaderName]: fakeSig }, payload);
    requestsSent += 1;
    tested.push({ check: 'invalid_signature', status: res.status, headerName: sigHeaderName });
    if (res.status >= 200 && res.status < 300) {
      findings.push({
        code: 'WEBHOOK_INVALID_SIGNATURE_ACCEPTED',
        title: 'Webhook endpoint accepted a request with a forged signature value',
        severity: 'CRITICAL',
        confidence: 'MEDIUM',
        classification: 'POTENTIAL',
        endpoint: redactedPath(input.webhookEndpointPath),
        method: 'POST',
        description: `A synthetic event payload was POSTed to ${redactedPath(input.webhookEndpointPath)} with a forged "${sigHeaderName}" header, and the endpoint responded HTTP ${res.status} instead of rejecting it. If the target uses a different signature header name than "${sigHeaderName}", this probe may not exercise its real verification path -- configure webhookSignatureHeaderName to match the provider's actual header.`,
        recommendation: "Verify the webhook provider's HMAC/signature over the raw request body server-side before processing any event, using a constant-time comparison.",
        evidence: { status: res.status, signatureHeaderName: sigHeaderName },
      });
    }
  } catch (err) {
    tested.push({ check: 'invalid_signature', error: err instanceof Error ? err.message.slice(0, 200) : 'request failed' });
  }

  // 3. Replay: resend the exact same (synthetic) body + header a second time.
  try {
    const fakeSig = `t=${Math.floor(Date.now() / 1000)},v1=${randomBytes(32).toString('hex')}`;
    const first = await sendWebhookProbe(url, policy, { [sigHeaderName]: fakeSig }, payload);
    requestsSent += 1;
    const second = await sendWebhookProbe(url, policy, { [sigHeaderName]: fakeSig }, payload);
    requestsSent += 1;
    tested.push({ check: 'replay', firstStatus: first.status, secondStatus: second.status });
    if (first.status >= 200 && first.status < 300 && second.status >= 200 && second.status < 300) {
      findings.push({
        code: 'WEBHOOK_REPLAY_ACCEPTED',
        title: 'Webhook endpoint accepted an identical event payload twice',
        severity: 'HIGH',
        confidence: 'LOW',
        classification: 'POTENTIAL',
        endpoint: redactedPath(input.webhookEndpointPath),
        method: 'POST',
        description: `The same synthetic event body and signature header were POSTed twice to ${redactedPath(input.webhookEndpointPath)}; both requests returned a 2xx response (HTTP ${first.status} then ${second.status}), suggesting no event-ID/timestamp replay protection at the HTTP-acceptance layer. Both requests used a forged signature, so this demonstrates only that the endpoint does not reject replays before/alongside signature checking -- it does not by itself prove business-logic replay was accepted.`,
        recommendation: 'Track processed event IDs and reject duplicates, and reject timestamps outside a short tolerance window, independent of signature validity.',
        evidence: { firstStatus: first.status, secondStatus: second.status },
      });
    }
  } catch (err) {
    tested.push({ check: 'replay', error: err instanceof Error ? err.message.slice(0, 200) : 'request failed' });
  }

  return {
    module: 'webhook_security_tests',
    summary:
      findings.length > 0
        ? `Webhook security tests found ${findings.length} potential signature/replay acceptance issue(s).`
        : 'Webhook security tests completed; the endpoint rejected all unsigned/forged/replayed probes.',
    scopeNote: `Only synthetic, module-crafted event payloads were sent to the configured webhook endpoint; findings reflect HTTP-layer acceptance only, never confirmed business-logic impact. Requests sent: ${requestsSent}.`,
    requestsSent,
    tested,
    findings,
  };
}
