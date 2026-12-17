import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { randomUUID } from 'node:crypto';
import type { ScanModule } from '../../lib/scan-modules';
import {
  buildAuthHeadersForIdentity,
  classifyProductionRequest,
  ProductionCircuitBreaker,
  redactSensitiveText,
  sha256Hex,
} from './production-safety-guard';
import type { ApiAuthzStoredConfig } from './website-config';

export type FindingClassification = 'CONFIRMED' | 'POTENTIAL' | 'INFORMATIONAL' | 'NOT_TESTED' | 'ERROR';

export interface EvidenceRecord {
  findingId: string;
  scanId: string;
  targetUrl: string;
  endpoint: string;
  httpMethod: string;
  timestamp: string;
  httpStatusCode?: number;
  sanitizedRequest: string;
  sanitizedResponse: string;
  relevantHeaders: Record<string, string>;
  bodyExcerpt: string;
  authContext: 'UNAUTHENTICATED' | 'ACCOUNT_A' | 'ACCOUNT_A_AND_B' | 'PASSIVE_OBSERVATION';
  testDescription: string;
  expectedBehavior: string;
  actualBehavior: string;
  securityImpact: string;
  reproductionSteps: string;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  classification: FindingClassification;
  sha256: string;
}

export interface PaymentFlowStage {
  stage:
    | 'PRODUCT_SELECTION'
    | 'CART'
    | 'CHECKOUT'
    | 'PAYMENT_INITIALIZATION'
    | 'PAYMENT_PROVIDER'
    | 'PAYMENT_CONFIRMATION'
    | 'ORDER_STATUS'
    | 'ORDER_CONFIRMATION';
  status: 'OBSERVED' | 'INFERRED' | 'NOT_OBSERVED';
  endpoints: string[];
  notes: string;
}

export type ProviderDetectionStatus =
  | 'PROVIDER_DETECTED'
  | 'PROVIDER_NOT_OBSERVED'
  | 'DETECTION_INCOMPLETE'
  | 'PROVIDER_UNKNOWN';

export interface PaymentSecurityAssessmentResult {
  productionOnlyMode: boolean;
  authContextUsed: string;
  providerDetectionStatus: ProviderDetectionStatus;
  providersDetected: string[];
  paymentRoutingEndpoints: string[];
  paymentFlowMap: PaymentFlowStage[];
  safetyDecisions: Array<{ endpoint: string; method: string; classification: string; allowed: boolean; reason: string }>;
  notTestedChecks: Array<{ check: string; reason: string }>;
  findings: Array<Record<string, unknown> & { evidenceRecord: EvidenceRecord }>;
  requestsSent: number;
  circuitBreakerTripped: boolean;
  summary: string;
  limitationsNote: string;
}

const PROVIDER_PATTERNS: Array<{ name: string; pattern: RegExp }> = [
  { name: 'Stripe', pattern: /js\.stripe\.com|stripe\.com\/v3|pk_(live|test)_[0-9a-zA-Z]+|Stripe\(/i },
  { name: 'PayPal', pattern: /paypal\.com\/sdk|paypalobjects\.com|paypal\.Buttons/i },
  { name: 'Adyen', pattern: /checkoutshopper-|adyen\.com|AdyenCheckout/i },
  { name: 'Braintree', pattern: /braintreegateway\.com|braintree-web|braintree\.client/i },
  { name: 'Square', pattern: /web\.squarecdn\.com|js\.squareup\.com|SqPaymentForm/i },
  { name: 'Authorize.Net', pattern: /jstest\.authorize\.net|js\.authorize\.net|Accept\.dispatchData/i },
  { name: 'Checkout.com', pattern: /cdn\.checkout\.com|Frames\.init/i },
  { name: 'PayHere', pattern: /payhere\.lk\/lib\/payhere\.js|payhere\.startPayment/i },
  { name: 'Razorpay', pattern: /checkout\.razorpay\.com|new Razorpay\(/i },
];

const CLIENT_PRICE_TRUST_RE = /(totalAmount|unitPrice|subtotal|discountAmount|grandTotal|cartTotal)\s*[:=]\s*[^;\n]{1,60}/i;
const CLIENT_PAYMENT_STATUS_RE = /(paymentStatus|payment_status|isPaid|paidStatus|orderStatus)\s*[:=]\s*\\?['"`]?(paid|succeeded|completed|confirmed|true)\\?['"`]?/i;
const WEBHOOK_OR_REFUND_PATH_RE = /\/(webhook|webhooks|ipn|refund|refunds|stripe\/webhook|paypal\/webhook)\b/i;

export function buildEvidenceRecord(input: Omit<EvidenceRecord, 'sha256' | 'timestamp'> & { timestamp?: string }): EvidenceRecord {
  const timestamp = input.timestamp ?? new Date().toISOString();
  const sanitizedRequest = redactSensitiveText(input.sanitizedRequest);
  const sanitizedResponse = redactSensitiveText(input.sanitizedResponse);
  const bodyExcerpt = redactSensitiveText(input.bodyExcerpt);
  const relevantHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(input.relevantHeaders)) {
    const lk = k.toLowerCase();
    if (lk.includes('cookie') || lk.includes('auth') || lk.includes('token') || lk.includes('secret')) {
      relevantHeaders[k] = '[REDACTED]';
    } else {
      relevantHeaders[k] = redactSensitiveText(v).slice(0, 200);
    }
  }
  const canonical = JSON.stringify({
    findingId: input.findingId,
    scanId: input.scanId,
    targetUrl: input.targetUrl,
    endpoint: input.endpoint,
    httpMethod: input.httpMethod,
    timestamp,
    httpStatusCode: input.httpStatusCode ?? null,
    sanitizedRequest,
    sanitizedResponse,
    bodyExcerpt,
    classification: input.classification,
  });
  return {
    ...input,
    timestamp,
    sanitizedRequest,
    sanitizedResponse,
    relevantHeaders,
    bodyExcerpt,
    sha256: sha256Hex(canonical),
  };
}

function collectPassiveTextAndPaths(passiveModules: ScanModule[] | undefined): {
  corpus: string;
  paths: string[];
} {
  const chunks: string[] = [];
  const pathSet = new Set<string>();
  for (const mod of passiveModules ?? []) {
    const data = mod.data as Record<string, unknown> | undefined;
    if (data) {
      if (Array.isArray(data.apiDiscovery)) {
        for (const item of data.apiDiscovery) {
          if (item && typeof item === 'object' && typeof (item as { endpoint?: unknown }).endpoint === 'string') {
            const clean = ((item as { endpoint: string }).endpoint.split('?')[0] || '/').split(/['"`),;\s]/)[0] || '/';
            if (clean.startsWith('/')) pathSet.add(clean);
          }
        }
      }
      if (Array.isArray(data.discoveredApiRoutes)) {
        for (const r of data.discoveredApiRoutes) {
          if (typeof r === 'string' && r.startsWith('/')) {
            pathSet.add((r.split('?')[0] || '/').split(/['"`),;\s]/)[0] || '/');
          }
        }
      }
      if (Array.isArray(data.pages)) {
        for (const p of data.pages) {
          if (p && typeof p === 'object' && typeof (p as { url?: unknown }).url === 'string') {
            try {
              pathSet.add(new URL((p as { url: string }).url).pathname);
            } catch { /* ignore */ }
          }
        }
      }
      chunks.push(JSON.stringify(data).slice(0, 8000));
    }
    for (const f of mod.findings ?? []) {
      chunks.push(`${f.title} ${f.description} ${JSON.stringify(f.evidence ?? {})}`);
    }
  }
  return { corpus: chunks.join('\n'), paths: [...pathSet] };
}

function checkOrderPaymentInconsistencies(payload: unknown): string[] {
  const issues: string[] = [];
  const visit = (node: unknown, depth: number) => {
    if (depth > 4 || !node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node.slice(0, 10)) visit(item, depth + 1);
      return;
    }
    const rec = node as Record<string, unknown>;
    const orderStatus = String(rec.orderStatus ?? rec.order_status ?? rec.status ?? '').toUpperCase();
    const paymentStatus = String(rec.paymentStatus ?? rec.payment_status ?? '').toUpperCase();
    const total = Number(rec.total ?? rec.amount ?? rec.grandTotal ?? rec.grand_total);
    if (
      orderStatus &&
      paymentStatus &&
      ['PAID', 'CONFIRMED', 'COMPLETED', 'FULFILLED', 'SHIPPED'].includes(orderStatus) &&
      ['UNPAID', 'PENDING', 'FAILED', 'CANCELLED', 'REQUIRES_PAYMENT'].includes(paymentStatus)
    ) {
      issues.push(`Order status "${orderStatus}" paired with payment status "${paymentStatus}".`);
    }
    if (
      ['PAID', 'CONFIRMED', 'COMPLETED', 'FULFILLED'].includes(orderStatus) &&
      Number.isFinite(total) &&
      total <= 0
    ) {
      issues.push(`Order status "${orderStatus}" has non-positive amount (${total}).`);
    }
    for (const val of Object.values(rec)) {
      if (val && typeof val === 'object') visit(val, depth + 1);
    }
  };
  visit(payload, 0);
  return issues.slice(0, 5);
}

/**
 * Production-safe Authenticated Payment & E-commerce Security Assessment Engine.
 * Strictly read-only: blocks checkout submissions, payment captures, refunds,
 * forged webhooks, and state-changing GETs via ProductionSafetyGuard.
 */
export async function runProductionPaymentSecurityAssessment(input: {
  scanId: string;
  targetUrl: string;
  policy: NetworkPolicy;
  passiveModules?: ScanModule[];
  discoveredEndpoints?: string[];
  browserProviders?: string[];
  authConfig?: ApiAuthzStoredConfig | null;
}): Promise<PaymentSecurityAssessmentResult> {
  const base = new URL(input.targetUrl);
  const breaker = new ProductionCircuitBreaker(4);
  const { corpus, paths } = collectPassiveTextAndPaths(input.passiveModules);
  const allPaths = [...new Set([...paths, ...(input.discoveredEndpoints ?? [])])];

  const providersDetected = [
    ...new Set([
      ...PROVIDER_PATTERNS.filter((p) => p.pattern.test(corpus)).map((p) => p.name),
      ...(input.browserProviders ?? []),
    ]),
  ];
  const paymentRoutingEndpoints = allPaths.filter((p) =>
    /\/(payment[-_]?routing|payment[-_]?methods?|payment[-_]?sources?|payments?\/intent|payments?\/init|checkout)\b/i.test(p),
  );
  const providerDetectionStatus: ProviderDetectionStatus =
    providersDetected.length > 0
      ? 'PROVIDER_DETECTED'
      : paymentRoutingEndpoints.length > 0
        ? 'DETECTION_INCOMPLETE'
        : 'PROVIDER_NOT_OBSERVED';

  const safetyDecisions: PaymentSecurityAssessmentResult['safetyDecisions'] = [];
  const findings: PaymentSecurityAssessmentResult['findings'] = [];
  let requestsSent = 0;

  const hasAuthA = Boolean(
    input.authConfig &&
      (input.authConfig.ownerBearerToken ||
        (input.authConfig.authType === 'BASIC' && input.authConfig.accountAEmail && input.authConfig.accountAPassword)),
  );
  const hasAuthB = Boolean(
    input.authConfig &&
      (input.authConfig.otherTenantBearerToken ||
        (input.authConfig.authType === 'BASIC' && input.authConfig.accountBEmail && input.authConfig.accountBPassword)),
  );
  const authContextUsed = hasAuthA && hasAuthB
    ? `${input.authConfig!.authType} (Account A + Account B)`
    : hasAuthA
      ? `${input.authConfig!.authType} (Account A only)`
      : 'UNAUTHENTICATED (no test credentials configured)';

  const notTestedChecks: Array<{ check: string; reason: string }> = [
    {
      check: 'Active Payment Bypass / Tampered Checkout Submission',
      reason: 'Blocked by ProductionSafetyGuard to prevent creating real orders or charging payment methods on live production.',
    },
    {
      check: 'Active Webhook Forgery / Replay Verification',
      reason: 'Blocked in production-only mode; server-side webhook signature verification requires staging or source inspection.',
    },
    {
      check: 'Active Refund Submission & Idempotency Replay',
      reason: 'Blocked in production-only mode to protect live financial transactions.',
    },
  ];
  if (!hasAuthB) {
    notTestedChecks.push({
      check: 'Cross-Account Order / Payment IDOR (Account A vs Account B)',
      reason: 'Requires two authorized test identities (Account B not configured).',
    });
  }

  // 1. Passive & JS indicators: client-side price / payment status trust
  if (CLIENT_PRICE_TRUST_RE.test(corpus)) {
    const id = randomUUID();
    const match = corpus.match(CLIENT_PRICE_TRUST_RE)?.[0] ?? 'client price/total field';
    findings.push({
      id,
      code: 'PAYMENT_CLIENT_SIDE_PRICE_INDICATOR',
      title: 'Client-side price or discount calculation indicator observed',
      severity: 'MEDIUM',
      confidence: 'LOW',
      classification: 'POTENTIAL',
      verificationStatus: 'POTENTIAL',
      endpoint: '/',
      method: 'GET',
      description: 'Public frontend code references price, subtotal, or discount fields on the client. Server-side price validation could not be verified without submitting a prohibited production checkout.',
      technicalImpact: 'If the backend trusts client-submitted prices or discounts instead of recalculating from server catalog records, attackers could alter order totals.',
      reproduction: 'Inspect frontend checkout requests in browser DevTools and verify in staging/code review that the backend ignores client-supplied unit prices and totals.',
      recommendation: 'Always compute product prices, taxes, shipping, and discounts exclusively on the server from authoritative catalog/promotion records.',
      evidence: { indicator: redactSensitiveText(match).slice(0, 120) },
      evidenceRecord: buildEvidenceRecord({
        findingId: id,
        scanId: input.scanId,
        targetUrl: input.targetUrl,
        endpoint: '/',
        httpMethod: 'GET',
        sanitizedRequest: `PASSIVE_INSPECTION ${base.origin}/`,
        sanitizedResponse: 'Public HTML/JS bundle observation',
        relevantHeaders: {},
        bodyExcerpt: match,
        authContext: 'PASSIVE_OBSERVATION',
        testDescription: 'Static inspection of public frontend resources for client-side pricing/discount trust indicators.',
        expectedBehavior: 'Pricing and totals are calculated authoritatively on the server.',
        actualBehavior: 'Client-side price/total references detected; server enforcement unverified in production-safe mode.',
        securityImpact: 'Potential price or discount manipulation if server fails to recompute totals.',
        reproductionSteps: 'Review checkout API payload in staging and confirm server rejects manipulated unitPrice/total values.',
        confidence: 'LOW',
        classification: 'POTENTIAL',
      }),
    });
  }

  if (CLIENT_PAYMENT_STATUS_RE.test(corpus)) {
    const id = randomUUID();
    const match = corpus.match(CLIENT_PAYMENT_STATUS_RE)?.[0] ?? 'client payment status reference';
    findings.push({
      id,
      code: 'PAYMENT_CLIENT_STATUS_INDICATOR',
      title: 'Client-side payment confirmation status reference observed',
      severity: 'MEDIUM',
      confidence: 'LOW',
      classification: 'POTENTIAL',
      verificationStatus: 'POTENTIAL',
      endpoint: '/',
      method: 'GET',
      description: 'Public frontend assets reference explicit payment/order confirmation status values. Frontend indicators alone do not prove backend payment bypass.',
      technicalImpact: 'If the backend trusts client-supplied paymentStatus flags without verifying the payment provider intent/webhook, unpaid orders might be marked paid.',
      reproduction: 'Verify in staging or backend code that order confirmation only occurs after server-to-server payment provider verification or signed webhook processing.',
      recommendation: 'Verify payment status directly with the payment provider API or via cryptographically signed webhooks before marking an order as paid.',
      evidence: { indicator: redactSensitiveText(match).slice(0, 120) },
      evidenceRecord: buildEvidenceRecord({
        findingId: id,
        scanId: input.scanId,
        targetUrl: input.targetUrl,
        endpoint: '/',
        httpMethod: 'GET',
        sanitizedRequest: `PASSIVE_INSPECTION ${base.origin}/`,
        sanitizedResponse: 'Public HTML/JS bundle observation',
        relevantHeaders: {},
        bodyExcerpt: match,
        authContext: 'PASSIVE_OBSERVATION',
        testDescription: 'Inspection of public frontend code for client-managed payment confirmation state.',
        expectedBehavior: 'Order payment confirmation is driven solely by server-verified provider state.',
        actualBehavior: 'Client-side payment/order status literal observed; backend verification cannot be tested safely in production.',
        securityImpact: 'Potential unpaid order acceptance if client status is trusted.',
        reproductionSteps: 'Audit payment confirmation endpoint in staging to confirm server verifies provider PaymentIntent/transaction status.',
        confidence: 'LOW',
        classification: 'POTENTIAL',
      }),
    });
  }

  // 2. Classify discovered payment/checkout/webhook/refund paths through ProductionSafetyGuard
  const webhookRefundPaths = allPaths.filter((p) => WEBHOOK_OR_REFUND_PATH_RE.test(p));
  for (const wrPath of webhookRefundPaths.slice(0, 5)) {
    const postDecision = classifyProductionRequest(wrPath, 'POST', { purpose: 'webhook_or_refund' });
    safetyDecisions.push({
      endpoint: wrPath,
      method: 'POST',
      classification: postDecision.classification,
      allowed: postDecision.allowed,
      reason: postDecision.reason,
    });
  }
  if (webhookRefundPaths.length > 0) {
    const id = randomUUID();
    findings.push({
      id,
      code: 'PAYMENT_WEBHOOK_OR_REFUND_ROUTE_DISCOVERED',
      title: 'Public reference to webhook or refund route observed',
      severity: 'INFORMATIONAL',
      confidence: 'MEDIUM',
      classification: 'INFORMATIONAL',
      verificationStatus: 'INFORMATIONAL',
      endpoint: webhookRefundPaths[0]!,
      method: 'GET',
      description: `Discovered ${webhookRefundPaths.length} webhook/refund route reference(s) (${webhookRefundPaths.slice(0, 3).join(', ')}). Active webhook/refund probing is blocked in production-safe mode.`,
      technicalImpact: 'Exposed webhook or refund routes must enforce cryptographic signature verification, replay protection, and strict role/ownership authorization.',
      reproduction: 'Review webhook signature checks and refund authorization in staging or source code.',
      recommendation: 'Verify provider webhook signatures with raw request bodies, enforce timestamp/event-ID replay protection, and restrict refund endpoints to authorized roles.',
      evidence: { routes: webhookRefundPaths.slice(0, 5) },
      evidenceRecord: buildEvidenceRecord({
        findingId: id,
        scanId: input.scanId,
        targetUrl: input.targetUrl,
        endpoint: webhookRefundPaths[0]!,
        httpMethod: 'GET',
        sanitizedRequest: `DISCOVERY_REFERENCE ${webhookRefundPaths[0]!}`,
        sanitizedResponse: 'Route observed in public surface/JS discovery',
        relevantHeaders: {},
        bodyExcerpt: webhookRefundPaths.slice(0, 5).join(', '),
        authContext: 'PASSIVE_OBSERVATION',
        testDescription: 'Passive identification of webhook and refund routes with ProductionSafetyGuard enforcement.',
        expectedBehavior: 'Webhook and refund mutations are blocked in production and require server-side signature/auth checks.',
        actualBehavior: 'Routes identified; active mutation testing safely blocked.',
        securityImpact: 'Informational surface observation.',
        reproductionSteps: 'Inspect webhook signature validation and refund role checks in non-production.',
        confidence: 'MEDIUM',
        classification: 'INFORMATIONAL',
      }),
    });
  }

  // 3. Authenticated Read-Only Order / Payment / Cart Correlation (Account A)
  const orderReadCandidates = allPaths
    .filter((p) => /\/(orders?|payments?|invoices?|billing|cart|me)\b/i.test(p))
    .slice(0, 4);

  if (hasAuthA && input.authConfig) {
    const authHeadersA = buildAuthHeadersForIdentity(input.authConfig, 'A');
    for (const candidate of orderReadCandidates) {
      if (breaker.isTripped()) break;
      const decision = classifyProductionRequest(candidate, 'GET', { purpose: 'authenticated_read_only_resource' });
      safetyDecisions.push({
        endpoint: candidate,
        method: 'GET',
        classification: decision.classification,
        allowed: decision.allowed,
        reason: decision.reason,
      });
      if (!decision.allowed) continue;

      try {
        const target = new URL(candidate, base).toString();
        const res = await safeFetch(target, input.policy, {
          method: 'GET',
          timeoutMs: 6_000,
          maxBytes: 64 * 1024,
          maxRedirects: 0,
          followRedirects: false,
          headers: { accept: 'application/json', ...authHeadersA },
        });
        requestsSent += 1;
        breaker.recordResponse(res.status);
        const ct = String(res.headers['content-type'] ?? '').toLowerCase();
        const text = res.body.subarray(0, 4096).toString('utf8');
        const isJson = ct.includes('application/json') || text.trimStart().startsWith('{') || text.trimStart().startsWith('[');
        if (res.status >= 200 && res.status < 300 && isJson) {
          try {
            const parsed = JSON.parse(text) as unknown;
            const inconsistencies = checkOrderPaymentInconsistencies(parsed);
            if (inconsistencies.length > 0) {
              const id = randomUUID();
              findings.push({
                id,
                code: 'PAYMENT_ORDER_STATUS_INCONSISTENCY',
                title: 'Order and payment status inconsistency observed in test account data',
                severity: 'HIGH',
                confidence: 'MEDIUM',
                classification: 'POTENTIAL',
                verificationStatus: 'POTENTIAL',
                endpoint: candidate,
                method: 'GET',
                description: `Read-only inspection of Account A's resource at ${candidate} revealed inconsistent order/payment state: ${inconsistencies.join(' ')}`,
                technicalImpact: 'Order fulfilment or paid status without matching settled payment status can indicate an unpaid-order acceptance flaw or state-machine bug.',
                reproduction: `Send an authenticated read-only GET to ${candidate} as Account A and compare orderStatus, paymentStatus, and total amount.`,
                recommendation: 'Enforce atomic state transitions so orders cannot enter PAID/CONFIRMED/FULFILLED states without a verified matching positive payment.',
                evidence: { endpoint: candidate, status: res.status, inconsistencies },
                evidenceRecord: buildEvidenceRecord({
                  findingId: id,
                  scanId: input.scanId,
                  targetUrl: input.targetUrl,
                  endpoint: candidate,
                  httpMethod: 'GET',
                  httpStatusCode: res.status,
                  sanitizedRequest: `GET ${candidate} (Auth: Account A ${input.authConfig.authType})`,
                  sanitizedResponse: `HTTP ${res.status} (${ct || 'application/json'})`,
                  relevantHeaders: { 'content-type': ct },
                  bodyExcerpt: inconsistencies.join(' '),
                  authContext: 'ACCOUNT_A',
                  testDescription: 'Authenticated read-only correlation of order status, payment status, and amount.',
                  expectedBehavior: 'Paid/confirmed orders always correspond to settled positive payments.',
                  actualBehavior: inconsistencies.join(' '),
                  securityImpact: 'Potential unpaid-order acceptance or payment state inconsistency.',
                  reproductionSteps: `GET ${candidate} with Account A credentials and inspect order/payment fields.`,
                  confidence: 'MEDIUM',
                  classification: 'POTENTIAL',
                }),
              });
            }
          } catch { /* ignore non-JSON parse */ }
        }
      } catch {
        breaker.recordFailure();
      }
    }
  }

  // 4. Build 8-stage Payment Flow Correlation Map
  const matchPaths = (re: RegExp) => allPaths.filter((p) => re.test(p)).slice(0, 5);
  const paymentFlowMap: PaymentFlowStage[] = [
    {
      stage: 'PRODUCT_SELECTION',
      status: matchPaths(/\/(products?|catalog|items?|shop)/i).length > 0 ? 'OBSERVED' : 'INFERRED',
      endpoints: matchPaths(/\/(products?|catalog|items?|shop)/i),
      notes: 'Public catalog/product routes.',
    },
    {
      stage: 'CART',
      status: matchPaths(/\/(cart|basket|bag)/i).length > 0 ? 'OBSERVED' : 'NOT_OBSERVED',
      endpoints: matchPaths(/\/(cart|basket|bag)/i),
      notes: 'Cart inspection is read-only; mutations blocked.',
    },
    {
      stage: 'CHECKOUT',
      status: matchPaths(/\/checkout/i).length > 0 ? 'OBSERVED' : 'NOT_OBSERVED',
      endpoints: matchPaths(/\/checkout/i),
      notes: 'Checkout submissions are strictly blocked in production.',
    },
    {
      stage: 'PAYMENT_INITIALIZATION',
      status: matchPaths(/\/(pay|payment|payments|intent)/i).length > 0 ? 'OBSERVED' : providersDetected.length > 0 ? 'INFERRED' : 'NOT_OBSERVED',
      endpoints: matchPaths(/\/(pay|payment|payments|intent)/i),
      notes: 'Payment initialization endpoints.',
    },
    {
      stage: 'PAYMENT_PROVIDER',
      status: providersDetected.length > 0 ? 'OBSERVED' : 'NOT_OBSERVED',
      endpoints: providersDetected,
      notes: providersDetected.length > 0 ? `Detected: ${providersDetected.join(', ')}` : 'No public payment SDK signature detected.',
    },
    {
      stage: 'PAYMENT_CONFIRMATION',
      status: matchPaths(/\/(confirm|callback|webhook|ipn)/i).length > 0 ? 'OBSERVED' : 'NOT_OBSERVED',
      endpoints: matchPaths(/\/(confirm|callback|webhook|ipn)/i),
      notes: 'Confirmation/webhook endpoints are never invoked in production.',
    },
    {
      stage: 'ORDER_STATUS',
      status: matchPaths(/\/(orders?|invoices?)/i).length > 0 ? 'OBSERVED' : 'NOT_OBSERVED',
      endpoints: matchPaths(/\/(orders?|invoices?)/i),
      notes: hasAuthA ? 'Checked read-only with Account A.' : 'Unauthenticated; test account required for order state correlation.',
    },
    {
      stage: 'ORDER_CONFIRMATION',
      status: matchPaths(/\/(thank-you|confirmation|receipt)/i).length > 0 ? 'OBSERVED' : 'NOT_OBSERVED',
      endpoints: matchPaths(/\/(thank-you|confirmation|receipt)/i),
      notes: 'Post-checkout confirmation pages.',
    },
  ];

  if (providerDetectionStatus === 'DETECTION_INCOMPLETE' && paymentRoutingEndpoints.length > 0) {
    const id = randomUUID();
    findings.push({
      id,
      code: 'PAYMENT_ROUTING_DETECTED_PROVIDER_UNCONFIRMED',
      title: 'Payment routing or checkout endpoint discovered; provider SDK loaded dynamically',
      severity: 'INFORMATIONAL',
      confidence: 'MEDIUM',
      classification: 'INFORMATIONAL',
      verificationStatus: 'INFORMATIONAL',
      endpoint: paymentRoutingEndpoints[0]!,
      method: 'GET',
      description: `Observed payment routing/checkout endpoint(s) (${paymentRoutingEndpoints.slice(0, 5).join(', ')}), indicating an active payment integration whose provider SDK did not execute in the unauthenticated/static view.`,
      technicalImpact: 'Informational observation; payment provider verification requires authenticated or active checkout session observation.',
      reproduction: `Inspect ${paymentRoutingEndpoints[0]!} in an authorized session to confirm active payment providers.`,
      recommendation: 'Verify server-side payment routing configuration and provider webhook/amount validation in staging.',
      evidence: { paymentRoutingEndpoints: paymentRoutingEndpoints.slice(0, 5), providerDetectionStatus },
      evidenceRecord: buildEvidenceRecord({
        findingId: id,
        scanId: input.scanId,
        targetUrl: input.targetUrl,
        endpoint: paymentRoutingEndpoints[0]!,
        httpMethod: 'GET',
        sanitizedRequest: `DISCOVERY ${paymentRoutingEndpoints[0]!}`,
        sanitizedResponse: 'Observed payment routing/checkout endpoint reference',
        relevantHeaders: {},
        bodyExcerpt: paymentRoutingEndpoints.slice(0, 5).join(', '),
        authContext: 'PASSIVE_OBSERVATION',
        testDescription: 'Payment routing and provider discovery correlation.',
        expectedBehavior: 'Identify payment provider integration from public scripts or routing endpoints.',
        actualBehavior: 'Payment routing/checkout endpoint observed; provider SDK not statically exposed.',
        securityImpact: 'Informational coverage note.',
        reproductionSteps: `Review ${paymentRoutingEndpoints[0]!} in authorized testing.`,
        confidence: 'MEDIUM',
        classification: 'INFORMATIONAL',
      }),
    });
  }

  const limitationsNote =
    'Production-only safety mode strictly blocks checkout submission, payment capture, refund execution, and forged webhooks. Server-side payment/price/signature validation cannot be proven without staging or source review and is classified as POTENTIAL or NOT_TESTED.';

  return {
    productionOnlyMode: true,
    authContextUsed,
    providerDetectionStatus,
    providersDetected,
    paymentRoutingEndpoints: paymentRoutingEndpoints.slice(0, 10),
    paymentFlowMap,
    safetyDecisions: safetyDecisions.slice(0, 20),
    notTestedChecks,
    findings,
    requestsSent,
    circuitBreakerTripped: breaker.isTripped(),
    summary: `Production-safe payment assessment: ${providersDetected.length} provider(s) detected (${providersDetected.join(', ') || 'none'}), ${findings.length} finding(s), auth=${authContextUsed}.`,
    limitationsNote,
  };
}
