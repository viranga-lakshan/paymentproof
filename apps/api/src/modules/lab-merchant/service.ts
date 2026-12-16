import { prisma, type LabMerchant, type LabOrder } from '@paymentproof/database';
import { hmacSha256Hex, randomToken, safeEqual } from '@paymentproof/security-utils';

/**
 * Built-in mock merchant backend for the PP-001…012 payment-logic, webhook
 * and order-integrity tests (see pp-tests.ts). Each organization gets its
 * own synthetic merchant, scoped to one LOCAL_LAB Target, so these tests run
 * against a backend PaymentProof itself owns rather than a real third
 * party's real payment gateway or checkout flow.
 *
 * `insecureMode` toggles the one piece of business logic every PP-00x
 * payment-bypass test probes (`attemptMarkPaid` below) between the naive,
 * vulnerable implementation the catalogue describes and the hardened one
 * that should replace it — so the same test case demonstrably fails against
 * the vulnerable path and passes against the fixed one, per the spec.
 */

export async function ensureLabMerchant(organizationId: string, targetId: string): Promise<LabMerchant> {
  const existing = await prisma.labMerchant.findUnique({ where: { targetId } });
  if (existing) return existing;
  return prisma.labMerchant.create({ data: { organizationId, targetId, webhookSecret: randomToken(32), insecureMode: false } });
}

export async function setInsecureMode(merchantId: string, insecureMode: boolean): Promise<void> {
  await prisma.labMerchant.update({ where: { id: merchantId }, data: { insecureMode } });
}

/** Wipes synthetic customers/orders/events; never touches real customer data (there is none here). */
export async function resetLabMerchant(merchantId: string): Promise<void> {
  await prisma.$transaction([
    prisma.labWebhookEvent.deleteMany({ where: { merchantId } }),
    prisma.labOrder.deleteMany({ where: { merchantId } }),
    prisma.labCustomer.deleteMany({ where: { merchantId } }),
  ]);
}

export async function createLabOrder(merchantId: string, opts: { amountCents: number; currency: string }): Promise<LabOrder> {
  const customer = await prisma.labCustomer.create({ data: { merchantId, email: `lab-${randomToken(6)}@example.test` } });
  return prisma.labOrder.create({ data: { merchantId, customerId: customer.id, amountCents: opts.amountCents, currency: opts.currency, status: 'PENDING' } });
}

export function signPayload(secret: string, payload: Record<string, unknown>): string {
  return hmacSha256Hex(secret, JSON.stringify(payload));
}

export interface PaymentSignal {
  /** How the claim of payment success reached the backend. */
  source: 'FRONTEND_REDIRECT' | 'WEBHOOK';
  /** Only meaningful for WEBHOOK: the signature the request actually carried, if any. */
  signature?: string;
  claimedStatus: 'SUCCEEDED' | 'FAILED' | 'CANCELLED';
  claimedAmountCents: number;
  claimedCurrency: string;
  transactionId: string;
  /** Provider-style idempotency key; required to exercise PP-004. */
  eventId: string;
}

export type MarkPaidOutcome =
  | { paid: true }
  | { paid: false; reason: 'FRONTEND_SIGNAL_NOT_TRUSTED' | 'INVALID_SIGNATURE' | 'NOT_A_SUCCESS_EVENT' | 'AMOUNT_MISMATCH' | 'INVALID_STATE_TRANSITION' | 'DUPLICATE_EVENT' | 'TRANSACTION_REUSED' };

/**
 * The one function every PP-001/002/003/004/005/006 test calls, varying only
 * the signal given. `merchant.insecureMode` selects which behaviour runs:
 *
 *  - insecure (vulnerable): any "SUCCEEDED"-looking signal from any source,
 *    with no signature, amount or state check, marks the order paid. This
 *    reproduces the exact bug class each PP code documents.
 *  - secure (fixed): trusts only a correctly signed webhook, carrying an
 *    event id never processed before, reporting SUCCEEDED, whose amount and
 *    currency match the order's own recorded total, whose transaction id is
 *    not already bound to a different order, and only while the order is
 *    still PENDING.
 */
export async function attemptMarkPaid(merchant: LabMerchant, order: LabOrder, signal: PaymentSignal): Promise<MarkPaidOutcome> {
  if (merchant.insecureMode) {
    // The naive implementation: any payment-related signal at all — a browser
    // redirect, an unsigned webhook, a declined/cancelled event, a stale
    // replay, a mismatched amount, another order's transaction id — is
    // treated as proof of payment. This single, deliberately permissive
    // branch is what PP-001/002/003/004/005/006 each independently exploit.
    await prisma.labOrder.update({ where: { id: order.id }, data: { status: 'PAID', providerTxnId: signal.transactionId } });
    await recordEvent(merchant.id, order.id, signal, true);
    return { paid: true };
  }

  // Secure path — every check below is required, in this order.
  if (signal.source !== 'WEBHOOK') {
    await recordEvent(merchant.id, order.id, signal, false);
    return { paid: false, reason: 'FRONTEND_SIGNAL_NOT_TRUSTED' };
  }
  const expected = signPayload(merchant.webhookSecret, webhookPayload(order.id, signal));
  if (!signal.signature || !safeEqual(signal.signature, expected)) {
    await recordEvent(merchant.id, order.id, signal, false);
    return { paid: false, reason: 'INVALID_SIGNATURE' };
  }
  const already = await prisma.labWebhookEvent.findUnique({ where: { merchantId_eventId: { merchantId: merchant.id, eventId: signal.eventId } } });
  if (already?.processedAt) {
    return { paid: false, reason: 'DUPLICATE_EVENT' };
  }
  if (signal.claimedStatus !== 'SUCCEEDED') {
    await recordEvent(merchant.id, order.id, signal, false);
    return { paid: false, reason: 'NOT_A_SUCCESS_EVENT' };
  }
  if (signal.claimedAmountCents !== order.amountCents || signal.claimedCurrency !== order.currency) {
    await recordEvent(merchant.id, order.id, signal, false);
    return { paid: false, reason: 'AMOUNT_MISMATCH' };
  }
  const reused = await prisma.labOrder.findFirst({ where: { merchantId: merchant.id, providerTxnId: signal.transactionId, NOT: { id: order.id } } });
  if (reused) {
    await recordEvent(merchant.id, order.id, signal, false);
    return { paid: false, reason: 'TRANSACTION_REUSED' };
  }
  if (order.status !== 'PENDING') {
    await recordEvent(merchant.id, order.id, signal, false);
    return { paid: false, reason: 'INVALID_STATE_TRANSITION' };
  }
  await prisma.labOrder.update({ where: { id: order.id }, data: { status: 'PAID', providerTxnId: signal.transactionId } });
  await recordEvent(merchant.id, order.id, signal, true);
  return { paid: true };
}

function webhookPayload(orderId: string, signal: PaymentSignal) {
  return { orderId, type: signal.claimedStatus, amountCents: signal.claimedAmountCents, currency: signal.claimedCurrency, transactionId: signal.transactionId };
}

async function recordEvent(merchantId: string, orderId: string, signal: PaymentSignal, processed: boolean) {
  await prisma.labWebhookEvent
    .create({
      data: {
        merchantId,
        orderId,
        eventId: signal.eventId,
        type: signal.claimedStatus,
        payload: webhookPayload(orderId, signal),
        processedAt: processed ? new Date() : null,
      },
    })
    .catch(() => undefined); // eventId may already exist (duplicate-delivery scenario); not an error here.
}

const ALLOWED_TRANSITIONS: Record<LabOrder['status'], ReadonlyArray<LabOrder['status']>> = {
  PENDING: ['PAID', 'FAILED', 'CANCELLED'],
  PAID: ['FULFILLED'],
  FAILED: [],
  CANCELLED: [],
  FULFILLED: [],
};

export type TransitionOutcome = { applied: true } | { applied: false; reason: 'INVALID_TRANSITION' };

/** PP-007: order state must follow the payment lifecycle, never an arbitrary jump. */
export async function attemptTransition(merchant: LabMerchant, order: LabOrder, to: LabOrder['status']): Promise<TransitionOutcome> {
  const allowed = merchant.insecureMode || ALLOWED_TRANSITIONS[order.status].includes(to);
  if (!allowed) return { applied: false, reason: 'INVALID_TRANSITION' };
  await prisma.labOrder.update({ where: { id: order.id }, data: { status: to } });
  return { applied: true };
}

export type FulfilOutcome = { released: true } | { released: false; reason: 'PAYMENT_NOT_VERIFIED' };

/** PP-009: fulfilment must never release before the order's own payment record is verified PAID. */
export async function attemptFulfil(merchant: LabMerchant, order: LabOrder): Promise<FulfilOutcome> {
  if (!merchant.insecureMode && order.status !== 'PAID') {
    return { released: false, reason: 'PAYMENT_NOT_VERIFIED' };
  }
  await prisma.labOrder.update({ where: { id: order.id }, data: { status: 'FULFILLED', fulfilledAt: new Date() } });
  return { released: true };
}

export interface ReconciliationMismatch {
  orderId: string;
  reason: 'PAID_WITHOUT_PROCESSED_EVENT' | 'EVENT_TRANSACTION_MISMATCH';
}

/** PP-012: every PAID order must have exactly one processed webhook event recorded with a matching transaction id. */
export async function reconcile(merchantId: string): Promise<ReconciliationMismatch[]> {
  const paidOrders = await prisma.labOrder.findMany({ where: { merchantId, status: { in: ['PAID', 'FULFILLED'] } }, include: { webhookEvents: true } });
  const mismatches: ReconciliationMismatch[] = [];
  for (const order of paidOrders) {
    const processed = order.webhookEvents.filter((e) => e.processedAt);
    if (processed.length === 0) {
      mismatches.push({ orderId: order.id, reason: 'PAID_WITHOUT_PROCESSED_EVENT' });
      continue;
    }
    const payload = processed[0]!.payload as { transactionId?: string };
    if (payload.transactionId !== order.providerTxnId) {
      mismatches.push({ orderId: order.id, reason: 'EVENT_TRANSACTION_MISMATCH' });
    }
  }
  return mismatches;
}

export async function getOrder(orderId: string): Promise<LabOrder | null> {
  return prisma.labOrder.findUnique({ where: { id: orderId } });
}
