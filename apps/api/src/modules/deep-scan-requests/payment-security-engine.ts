import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { randomUUID } from 'node:crypto';
import type { ScanModule } from '../../lib/scan-modules';
import type { SanitizedHarEntry } from './browser-engine';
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
  sanitizedRequestBody?: string;
  sanitizedResponseBody?: string;
  testEnvironment: 'LOCAL_LAB' | 'PRODUCTION';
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

export interface PaymentIntegrityTestCoverage {
  priceValidation: { checked: boolean; findingCount: number };
  cartIntegrity: { checked: boolean; findingCount: number };
  orderIntegrity: { checked: boolean; findingCount: number };
  paymentVerification: { checked: boolean; findingCount: number };
}

export interface PaymentSecurityAssessmentResult {
  productionOnlyMode: boolean;
  testEnvironment: 'LOCAL_LAB' | 'PRODUCTION';
  authContextUsed: string;
  providerDetectionStatus: ProviderDetectionStatus;
  providersDetected: string[];
  paymentRoutingEndpoints: string[];
  paymentFlowMap: PaymentFlowStage[];
  safetyDecisions: Array<{ endpoint: string; method: string; classification: string; allowed: boolean; reason: string }>;
  notTestedChecks: Array<{ check: string; reason: string }>;
  testCoverage: PaymentIntegrityTestCoverage;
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
  // Defense-in-depth: bodies are already redacted/truncated at capture time in
  // the browser engine via captureSanitizedBody; apply a second text-level pass
  // here so an evidence record is never trusted blind even if assembled manually.
  const sanitizedRequestBody = input.sanitizedRequestBody ? redactSensitiveText(input.sanitizedRequestBody) : undefined;
  const sanitizedResponseBody = input.sanitizedResponseBody ? redactSensitiveText(input.sanitizedResponseBody) : undefined;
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
    sanitizedRequestBody: sanitizedRequestBody ?? null,
    sanitizedResponseBody: sanitizedResponseBody ?? null,
    testEnvironment: input.testEnvironment,
    classification: input.classification,
  });
  return {
    ...input,
    timestamp,
    sanitizedRequest,
    sanitizedResponse,
    relevantHeaders,
    bodyExcerpt,
    sanitizedRequestBody,
    sanitizedResponseBody,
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
    const paymentAmount = Number(rec.paymentAmount ?? rec.payment_amount ?? rec.amountPaid ?? rec.amount_paid ?? rec.paidAmount);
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
    if (Number.isFinite(total) && Number.isFinite(paymentAmount) && Math.abs(total - paymentAmount) > 0.01) {
      issues.push(`Order amount (${total}) does not match recorded payment amount (${paymentAmount}).`);
    }
    for (const val of Object.values(rec)) {
      if (val && typeof val === 'object') visit(val, depth + 1);
    }
  };
  visit(payload, 0);
  return issues.slice(0, 5);
}

type CartIntegrityIssueKind = 'SUBTOTAL_MISMATCH' | 'CURRENCY_INCONSISTENCY' | 'INVALID_QUANTITY' | 'DISCOUNT_MISMATCH';

interface CartIntegrityIssue {
  kind: CartIntegrityIssueKind;
  message: string;
}

/**
 * Purely passive, arithmetic cart-integrity recomputation: sums captured
 * line-item quantity*unitPrice against the stated subtotal/total, checks
 * currency consistency across line items, validates quantities, and checks
 * discount arithmetic. Never sends a request; only recomputes numbers already
 * present in an observed (non-tampered) cart/checkout response body.
 */
function checkCartIntegrity(payload: unknown): CartIntegrityIssue[] {
  const issues: CartIntegrityIssue[] = [];
  if (!payload || typeof payload !== 'object') return issues;
  const rec = payload as Record<string, unknown>;
  const items = (rec.items ?? rec.lineItems ?? rec.line_items ?? rec.products ?? rec.cartItems) as unknown;
  if (!Array.isArray(items) || items.length === 0) return issues;

  let computedSubtotal = 0;
  const currencies = new Set<string>();
  let anyLineUsable = false;
  for (const item of items.slice(0, 50)) {
    if (!item || typeof item !== 'object') continue;
    const lineItem = item as Record<string, unknown>;
    const quantity = Number(lineItem.quantity ?? lineItem.qty);
    const unitPrice = Number(lineItem.unitPrice ?? lineItem.unit_price ?? lineItem.price);
    const lineCurrency = lineItem.currency ?? lineItem.currencyCode;
    if (lineCurrency !== undefined) currencies.add(String(lineCurrency).toUpperCase());
    if (Number.isFinite(quantity) && (quantity <= 0 || !Number.isInteger(quantity))) {
      issues.push({ kind: 'INVALID_QUANTITY', message: `Line item quantity "${quantity}" is non-positive or non-integer.` });
    }
    if (Number.isFinite(quantity) && Number.isFinite(unitPrice)) {
      computedSubtotal += quantity * unitPrice;
      anyLineUsable = true;
    }
  }

  const topCurrency = rec.currency ?? rec.currencyCode;
  if (topCurrency !== undefined) currencies.add(String(topCurrency).toUpperCase());
  if (currencies.size > 1) {
    issues.push({ kind: 'CURRENCY_INCONSISTENCY', message: `Multiple distinct currency codes observed in one cart: ${[...currencies].join(', ')}.` });
  }

  const statedSubtotal = Number(rec.subtotal ?? rec.sub_total);
  if (anyLineUsable && Number.isFinite(statedSubtotal) && Math.abs(computedSubtotal - statedSubtotal) > 0.01) {
    issues.push({
      kind: 'SUBTOTAL_MISMATCH',
      message: `Recomputed line-item subtotal (${computedSubtotal.toFixed(2)}) does not match stated subtotal (${statedSubtotal}).`,
    });
  }

  const discountAmount = Number(rec.discountAmount ?? rec.discount_amount ?? rec.discount);
  const statedTotal = Number(rec.total ?? rec.grandTotal ?? rec.grand_total);
  const baseForDiscount = Number.isFinite(statedSubtotal) ? statedSubtotal : computedSubtotal;
  if (Number.isFinite(discountAmount) && Number.isFinite(statedTotal) && (anyLineUsable || Number.isFinite(statedSubtotal))) {
    const expectedTotal = baseForDiscount - discountAmount;
    if (Math.abs(expectedTotal - statedTotal) > 0.01) {
      issues.push({
        kind: 'DISCOUNT_MISMATCH',
        message: `Subtotal (${baseForDiscount}) minus discount (${discountAmount}) = ${expectedTotal.toFixed(2)}, but stated total is ${statedTotal}.`,
      });
    }
  }

  return issues.slice(0, 5);
}

const CART_INTEGRITY_FINDING_META: Record<CartIntegrityIssueKind, { code: string; title: string; severity: string }> = {
  SUBTOTAL_MISMATCH: {
    code: 'PAYMENT_CART_SUBTOTAL_MISMATCH',
    title: 'Cart subtotal does not match recomputed line-item total',
    severity: 'HIGH',
  },
  CURRENCY_INCONSISTENCY: {
    code: 'PAYMENT_CART_CURRENCY_INCONSISTENCY',
    title: 'Inconsistent currency codes observed within a single cart',
    severity: 'MEDIUM',
  },
  INVALID_QUANTITY: {
    code: 'PAYMENT_CART_INVALID_QUANTITY_ACCEPTED',
    title: 'Non-positive or non-integer cart quantity observed',
    severity: 'MEDIUM',
  },
  DISCOUNT_MISMATCH: {
    code: 'PAYMENT_CART_DISCOUNT_CALCULATION_MISMATCH',
    title: 'Discount arithmetic does not reconcile with stated cart total',
    severity: 'HIGH',
  },
};

const PRICE_FIELD_KEY_RE = /^(price|unitPrice|unit_price|amount|total|subtotal|sub_total|discount|discountAmount|discount_amount|grandTotal|grand_total|cartTotal|cart_total)$/i;
const IDEMPOTENCY_KEY_RE = /^(idempotencyKey|idempotency_key|eventId|event_id|requestId|request_id)$/i;

function findKeysByPattern(payload: unknown, pattern: RegExp, depth = 0, acc: string[] = []): string[] {
  if (depth > 4 || !payload || typeof payload !== 'object' || acc.length >= 10) return acc;
  if (Array.isArray(payload)) {
    for (const item of payload.slice(0, 10)) findKeysByPattern(item, pattern, depth + 1, acc);
    return acc;
  }
  for (const [k, v] of Object.entries(payload as Record<string, unknown>)) {
    if (pattern.test(k) && (typeof v === 'number' || typeof v === 'string') && !acc.includes(k)) acc.push(k);
    if (v && typeof v === 'object') findKeysByPattern(v, pattern, depth + 1, acc);
  }
  return acc;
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
  /** Sanitized browser HAR entries (request/response bodies already redacted at capture time). */
  harEvidence?: SanitizedHarEntry[];
}): Promise<PaymentSecurityAssessmentResult> {
  const base = new URL(input.targetUrl);
  const breaker = new ProductionCircuitBreaker(4);
  const { corpus, paths } = collectPassiveTextAndPaths(input.passiveModules);
  const allPaths = [...new Set([...paths, ...(input.discoveredEndpoints ?? [])])];
  const harEvidence = input.harEvidence ?? [];
  // "Lab" targets (explicit admin allow-listed, off by default) permit safe
  // synthetic staging testing; everything else is treated as production, where
  // active price/payment tampering is never attempted (see notTestedChecks).
  const testEnvironment: 'LOCAL_LAB' | 'PRODUCTION' = input.policy.allowPrivateNetworks ? 'LOCAL_LAB' : 'PRODUCTION';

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
        testEnvironment,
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
        testEnvironment,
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
        testEnvironment,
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
                  testEnvironment,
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
        testEnvironment,
      }),
    });
  }

  // 5. Evidence-based checks driven by captured browser HAR request/response
  // bodies (server-side price validation signals, cart integrity recomputation,
  // order/payment consistency, and idempotency observation). All of these are
  // strictly passive/read-only: HAR bodies were either genuinely observed
  // responses, or requests the browser attempted that ProductionSafetyGuard
  // already blocked before they reached the network.
  const testCoverage = {
    priceValidation: { checked: false, findingCount: 0 },
    cartIntegrity: { checked: false, findingCount: 0 },
    orderIntegrity: { checked: false, findingCount: 0 },
    paymentVerification: { checked: false, findingCount: 0 },
  };
  const reportedPriceOrCartEndpoints = new Set<string>();
  const reportedOrderEndpoints = new Set<string>();
  const reportedIdempotencyEndpoints = new Set<string>();

  for (const har of harEvidence.slice(0, 60)) {
    if (!/\/(cart|basket|bag|checkout|order|orders|payment|payments)\b/i.test(har.url)) continue;

    // 5a. Server-side price validation: client-submitted price-like fields.
    if (har.requestBodyCaptured && har.sanitizedRequestBody) {
      testCoverage.priceValidation.checked = true;
      let parsedReqBody: unknown;
      try {
        parsedReqBody = JSON.parse(har.sanitizedRequestBody);
      } catch {
        parsedReqBody = undefined;
      }
      const priceFields = parsedReqBody ? findKeysByPattern(parsedReqBody, PRICE_FIELD_KEY_RE) : [];
      if (priceFields.length > 0 && !reportedPriceOrCartEndpoints.has(`price::${har.url}`)) {
        reportedPriceOrCartEndpoints.add(`price::${har.url}`);
        testCoverage.priceValidation.findingCount += 1;
        const id = randomUUID();
        const blockedNote = har.blockedByGuard
          ? ` This request was blocked by ProductionSafetyGuard before reaching the server (${har.blockReason ?? 'mutating request'}); server-side enforcement could not be verified.`
          : ' Server-side recomputation of this value could not be verified without submitting a prohibited tampered request.';
        findings.push({
          id,
          code: 'PAYMENT_CLIENT_SUBMITTED_PRICE_FIELD',
          title: 'Client-submitted price/amount field observed in captured request',
          severity: 'MEDIUM',
          confidence: 'LOW',
          classification: 'POTENTIAL',
          verificationStatus: 'POTENTIAL',
          endpoint: har.url,
          method: har.method,
          description: `A ${har.method} request to ${har.url} carried client-submitted price/amount-like field(s): ${priceFields.join(', ')}.${blockedNote}`,
          technicalImpact: 'If the server trusts this client-submitted value instead of recalculating it from authoritative catalog/order records, order totals could be manipulated.',
          reproduction: `Review the server handler for ${har.url} and confirm it ignores client-supplied ${priceFields.join('/')} and recomputes from server-side records.`,
          recommendation: 'Always compute prices, totals, and discounts exclusively on the server from authoritative catalog/promotion records; never trust client-submitted amounts.',
          evidence: { endpoint: har.url, method: har.method, priceFields, blockedByGuard: Boolean(har.blockedByGuard) },
          evidenceRecord: buildEvidenceRecord({
            findingId: id,
            scanId: input.scanId,
            targetUrl: input.targetUrl,
            endpoint: har.url,
            httpMethod: har.method,
            httpStatusCode: har.status,
            sanitizedRequest: `${har.method} ${har.url}`,
            sanitizedResponse: har.blockedByGuard ? 'BLOCKED_BY_GUARD' : `HTTP ${har.status ?? 'n/a'}`,
            relevantHeaders: har.sanitizedRequestHeaders,
            bodyExcerpt: priceFields.join(', '),
            sanitizedRequestBody: har.sanitizedRequestBody,
            sanitizedResponseBody: har.sanitizedResponseBody,
            authContext: 'PASSIVE_OBSERVATION',
            testDescription: 'Captured-evidence inspection of client-submitted price/amount fields on cart/checkout/order requests.',
            expectedBehavior: 'Server recomputes price/amount fields from authoritative records and ignores client-submitted values.',
            actualBehavior: `Client submitted ${priceFields.join(', ')}${har.blockedByGuard ? '; request was blocked before reaching the server' : '; server-side handling not independently verifiable in production-safe mode'}.`,
            securityImpact: 'Potential price/total manipulation if the server trusts client-submitted amounts.',
            reproductionSteps: `Inspect the ${har.method} ${har.url} handler and confirm server-side price recomputation.`,
            confidence: 'LOW',
            classification: 'POTENTIAL',
            testEnvironment,
          }),
        });
      }
    }

    // 5b. Cart integrity: passive arithmetic recomputation of a genuinely observed response.
    if (har.responseBodyCaptured && har.sanitizedResponseBody && !har.bodyTruncated && !reportedPriceOrCartEndpoints.has(`cart::${har.url}`)) {
      let parsedRespBody: unknown;
      try {
        parsedRespBody = JSON.parse(har.sanitizedResponseBody);
      } catch {
        parsedRespBody = undefined;
      }
      if (parsedRespBody !== undefined) {
        testCoverage.cartIntegrity.checked = true;
        const cartIssues = checkCartIntegrity(parsedRespBody);
        if (cartIssues.length > 0) {
          reportedPriceOrCartEndpoints.add(`cart::${har.url}`);
          testCoverage.cartIntegrity.findingCount += cartIssues.length;
          for (const issue of cartIssues) {
            const meta = CART_INTEGRITY_FINDING_META[issue.kind];
            const id = randomUUID();
            findings.push({
              id,
              code: meta.code,
              title: meta.title,
              severity: meta.severity,
              confidence: 'MEDIUM',
              classification: 'POTENTIAL',
              verificationStatus: 'POTENTIAL',
              endpoint: har.url,
              method: har.method,
              description: `Passive recomputation of the cart/checkout response from ${har.url} found: ${issue.message}`,
              technicalImpact: 'Cart arithmetic that does not reconcile on the server can allow under-charging, discount stacking, or inconsistent order totals at checkout.',
              reproduction: `Re-load ${har.url} and recompute quantity*unitPrice for each line item against the stated subtotal/total/discount.`,
              recommendation: 'Recompute and validate cart subtotal, discount, currency, and total exclusively on the server for every cart/checkout response.',
              evidence: { endpoint: har.url, issue: issue.kind },
              evidenceRecord: buildEvidenceRecord({
                findingId: id,
                scanId: input.scanId,
                targetUrl: input.targetUrl,
                endpoint: har.url,
                httpMethod: har.method,
                httpStatusCode: har.status,
                sanitizedRequest: `${har.method} ${har.url}`,
                sanitizedResponse: `HTTP ${har.status ?? 'n/a'}`,
                relevantHeaders: har.sanitizedResponseHeaders,
                bodyExcerpt: issue.message,
                sanitizedRequestBody: har.sanitizedRequestBody,
                sanitizedResponseBody: har.sanitizedResponseBody,
                authContext: 'PASSIVE_OBSERVATION',
                testDescription: 'Passive cart-integrity arithmetic recomputation from an observed (non-tampered) response.',
                expectedBehavior: 'Line-item quantity*unitPrice, currency, and discount arithmetic reconcile with the stated subtotal/total.',
                actualBehavior: issue.message,
                securityImpact: 'Potential cart/discount manipulation or server-side calculation bug.',
                reproductionSteps: `Re-fetch ${har.url} and recompute cart arithmetic from the line items.`,
                confidence: 'MEDIUM',
                classification: 'POTENTIAL',
                testEnvironment,
              }),
            });
          }
        }
      }
    }

    // 5c. Order/payment consistency from passively captured response evidence.
    if (har.responseBodyCaptured && har.sanitizedResponseBody && !reportedOrderEndpoints.has(har.url)) {
      let parsedOrderBody: unknown;
      try {
        parsedOrderBody = JSON.parse(har.sanitizedResponseBody);
      } catch {
        parsedOrderBody = undefined;
      }
      if (parsedOrderBody !== undefined) {
        testCoverage.orderIntegrity.checked = true;
        const orderIssues = checkOrderPaymentInconsistencies(parsedOrderBody);
        if (orderIssues.length > 0) {
          reportedOrderEndpoints.add(har.url);
          testCoverage.orderIntegrity.findingCount += 1;
          const id = randomUUID();
          findings.push({
            id,
            code: 'PAYMENT_ORDER_STATUS_INCONSISTENCY',
            title: 'Order and payment status inconsistency observed in passively captured network evidence',
            severity: 'HIGH',
            confidence: 'LOW',
            classification: 'POTENTIAL',
            verificationStatus: 'POTENTIAL',
            endpoint: har.url,
            method: har.method,
            description: `Passive inspection of a captured response from ${har.url} revealed inconsistent order/payment state: ${orderIssues.join(' ')}`,
            technicalImpact: 'Order fulfilment or paid status without a matching settled payment amount/status can indicate an unpaid-order acceptance flaw or state-machine bug.',
            reproduction: `Re-observe ${har.url} and compare orderStatus/paymentStatus and order amount vs payment amount.`,
            recommendation: 'Enforce atomic state transitions so orders cannot enter PAID/CONFIRMED/FULFILLED states without a verified matching positive payment of the same amount.',
            evidence: { endpoint: har.url, inconsistencies: orderIssues },
            evidenceRecord: buildEvidenceRecord({
              findingId: id,
              scanId: input.scanId,
              targetUrl: input.targetUrl,
              endpoint: har.url,
              httpMethod: har.method,
              httpStatusCode: har.status,
              sanitizedRequest: `${har.method} ${har.url}`,
              sanitizedResponse: `HTTP ${har.status ?? 'n/a'}`,
              relevantHeaders: har.sanitizedResponseHeaders,
              bodyExcerpt: orderIssues.join(' '),
              sanitizedRequestBody: har.sanitizedRequestBody,
              sanitizedResponseBody: har.sanitizedResponseBody,
              authContext: 'PASSIVE_OBSERVATION',
              testDescription: 'Passive order/payment consistency check against a genuinely observed (non-tampered) response.',
              expectedBehavior: 'Paid/confirmed orders always correspond to a settled payment of the same amount.',
              actualBehavior: orderIssues.join(' '),
              securityImpact: 'Potential unpaid-order acceptance or payment state inconsistency.',
              reproductionSteps: `Re-observe ${har.url} and inspect order/payment fields.`,
              confidence: 'LOW',
              classification: 'POTENTIAL',
              testEnvironment,
            }),
          });
        }
      }
    }

    // 5d. Payment verification: idempotency/event-id field observation (informational only).
    for (const body of [har.sanitizedRequestBody, har.sanitizedResponseBody]) {
      if (!body || reportedIdempotencyEndpoints.has(har.url)) continue;
      let parsedBody: unknown;
      try {
        parsedBody = JSON.parse(body);
      } catch {
        continue;
      }
      testCoverage.paymentVerification.checked = true;
      const idempotencyKeys = findKeysByPattern(parsedBody, IDEMPOTENCY_KEY_RE);
      if (idempotencyKeys.length > 0) {
        reportedIdempotencyEndpoints.add(har.url);
        testCoverage.paymentVerification.findingCount += 1;
        const id = randomUUID();
        findings.push({
          id,
          code: 'PAYMENT_IDEMPOTENCY_FIELD_OBSERVED',
          title: 'Idempotency/event-ID field observed on payment-related traffic',
          severity: 'INFORMATIONAL',
          confidence: 'MEDIUM',
          classification: 'INFORMATIONAL',
          verificationStatus: 'INFORMATIONAL',
          endpoint: har.url,
          method: har.method,
          description: `Observed field(s) suggesting idempotency/event tracking (${idempotencyKeys.join(', ')}) on ${har.url}. Active replay-protection verification requires staging/source review and is not attempted in production-safe mode.`,
          technicalImpact: 'Without server-side idempotency enforcement, duplicate webhook/payment events could be processed more than once (e.g. double-fulfilling an order).',
          reproduction: `Review server handling of ${idempotencyKeys.join('/')} on ${har.url} for duplicate-event rejection.`,
          recommendation: 'Persist and check idempotency keys/event IDs server-side before processing a payment event, rejecting duplicates.',
          evidence: { endpoint: har.url, idempotencyKeys },
          evidenceRecord: buildEvidenceRecord({
            findingId: id,
            scanId: input.scanId,
            targetUrl: input.targetUrl,
            endpoint: har.url,
            httpMethod: har.method,
            httpStatusCode: har.status,
            sanitizedRequest: `${har.method} ${har.url}`,
            sanitizedResponse: `HTTP ${har.status ?? 'n/a'}`,
            relevantHeaders: har.sanitizedRequestHeaders,
            bodyExcerpt: idempotencyKeys.join(', '),
            sanitizedRequestBody: har.sanitizedRequestBody,
            sanitizedResponseBody: har.sanitizedResponseBody,
            authContext: 'PASSIVE_OBSERVATION',
            testDescription: 'Passive observation of idempotency/event-ID fields relevant to payment duplicate-event protection.',
            expectedBehavior: 'Duplicate idempotency keys/event IDs are rejected server-side.',
            actualBehavior: `Idempotency/event field(s) observed: ${idempotencyKeys.join(', ')}; replay protection not independently verifiable.`,
            securityImpact: 'Informational coverage note on duplicate-event protection surface.',
            reproductionSteps: `Review ${har.url} handler for idempotency key storage and duplicate rejection.`,
            confidence: 'MEDIUM',
            classification: 'INFORMATIONAL',
            testEnvironment,
          }),
        });
      }
    }
  }

  notTestedChecks.push({
    check: 'Active Server-Side Price/Quantity Tampering Verification',
    reason:
      testEnvironment === 'PRODUCTION'
        ? 'Submitting a manipulated price/quantity value is a mutating request; ProductionSafetyGuard blocks all mutating requests in production to avoid creating real orders or financial side effects. Only passive price-field presence and arithmetic consistency were checked.'
        : 'No admin-approved synthetic test product/order contract is configured for this lab target; active tampering requires a documented, explicitly-approved API contract and is not attempted generically.',
  });

  const limitationsNote =
    'Production-only safety mode strictly blocks checkout submission, payment capture, refund execution, and forged webhooks. Server-side payment/price/signature validation cannot be proven without staging or source review and is classified as POTENTIAL or NOT_TESTED.';

  return {
    productionOnlyMode: true,
    testEnvironment,
    authContextUsed,
    providerDetectionStatus,
    providersDetected,
    paymentRoutingEndpoints: paymentRoutingEndpoints.slice(0, 10),
    paymentFlowMap,
    safetyDecisions: safetyDecisions.slice(0, 20),
    notTestedChecks,
    testCoverage,
    findings,
    requestsSent,
    circuitBreakerTripped: breaker.isTripped(),
    summary: `Production-safe payment assessment: ${providersDetected.length} provider(s) detected (${providersDetected.join(', ') || 'none'}), ${findings.length} finding(s), auth=${authContextUsed}.`,
    limitationsNote,
  };
}
