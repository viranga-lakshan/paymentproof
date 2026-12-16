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
    // The DB unique index on (merchantId, providerTxnId) protects SECURE mode;
    // in vulnerable demo mode we still mark the order PAID even if the txnId
    // was already claimed by another order (simulating missing app-level binding).
    const existingClaim = await prisma.labOrder.findFirst({
      where: { merchantId: merchant.id, providerTxnId: signal.transactionId, id: { not: order.id } },
      select: { id: true },
    });
    await prisma.labOrder.update({
      where: { id: order.id },
      data: { status: 'PAID', ...(existingClaim ? {} : { providerTxnId: signal.transactionId }) },
    });
    await recordEvent(merchant.id, order.id, signal, true);
    return { paid: true };
  }

  // Secure path — verify the provider signal first, then apply the event and
  // order transition atomically. The database unique constraints are the final
  // guard against concurrent duplicate events and transaction reuse.
  if (signal.source !== 'WEBHOOK') {
    await recordRejectedEvent(merchant.id, order.id, signal);
    return { paid: false, reason: 'FRONTEND_SIGNAL_NOT_TRUSTED' };
  }
  const expected = signPayload(merchant.webhookSecret, webhookPayload(order.id, signal));
  if (!signal.signature || !safeEqual(signal.signature, expected)) {
    await recordRejectedEvent(merchant.id, order.id, signal);
    return { paid: false, reason: 'INVALID_SIGNATURE' };
  }
  if (signal.claimedStatus !== 'SUCCEEDED') {
    await recordRejectedEvent(merchant.id, order.id, signal);
    return { paid: false, reason: 'NOT_A_SUCCESS_EVENT' };
  }
  if (signal.claimedAmountCents !== order.amountCents || signal.claimedCurrency !== order.currency) {
    await recordRejectedEvent(merchant.id, order.id, signal);
    return { paid: false, reason: 'AMOUNT_MISMATCH' };
  }
  const previouslyReceived = await prisma.labWebhookEvent.findUnique({
    where: { merchantId_eventId: { merchantId: merchant.id, eventId: signal.eventId } },
    select: { id: true },
  });
  if (previouslyReceived) return { paid: false, reason: 'DUPLICATE_EVENT' };
  if (order.status !== 'PENDING') {
    await recordRejectedEvent(merchant.id, order.id, signal);
    return { paid: false, reason: 'INVALID_STATE_TRANSITION' };
  }

  try {
    const applied = await prisma.$transaction(async (tx) => {
      await tx.labWebhookEvent.create({
        data: {
          merchantId: merchant.id,
          orderId: order.id,
          eventId: signal.eventId,
          type: signal.claimedStatus,
          payload: webhookPayload(order.id, signal),
        },
      });
      const changed = await tx.labOrder.updateMany({
        where: { id: order.id, merchantId: merchant.id, status: 'PENDING', providerTxnId: null },
        data: { status: 'PAID', providerTxnId: signal.transactionId },
      });
      if (changed.count !== 1) {
        // Do not consume an event id when the order transition did not happen.
        await tx.labWebhookEvent.deleteMany({ where: { merchantId: merchant.id, eventId: signal.eventId } });
        return false;
      }
      await tx.labWebhookEvent.update({
        where: { merchantId_eventId: { merchantId: merchant.id, eventId: signal.eventId } },
        data: { processedAt: new Date() },
      });
      return true;
    });
    return applied
      ? { paid: true }
      : { paid: false, reason: 'INVALID_STATE_TRANSITION' };
  } catch (error) {
    if ((error as { code?: string })?.code !== 'P2002') throw error;
    const duplicateEvent = await prisma.labWebhookEvent.findUnique({
      where: { merchantId_eventId: { merchantId: merchant.id, eventId: signal.eventId } },
      select: { id: true },
    });
    if (duplicateEvent) return { paid: false, reason: 'DUPLICATE_EVENT' };
    const reused = await prisma.labOrder.findFirst({
      where: { merchantId: merchant.id, providerTxnId: signal.transactionId, NOT: { id: order.id } },
      select: { id: true },
    });
    if (reused) return { paid: false, reason: 'TRANSACTION_REUSED' };
    throw error;
  }
}

function webhookPayload(orderId: string, signal: PaymentSignal) {
  return { orderId, eventId: signal.eventId, type: signal.claimedStatus, amountCents: signal.claimedAmountCents, currency: signal.claimedCurrency, transactionId: signal.transactionId };
}

/**
 * Invalid/untrusted deliveries are retained for the synthetic audit trail, but
 * their caller-supplied event IDs must not reserve the provider's idempotency
 * namespace. Otherwise an unsigned request could pre-claim a legitimate event
 * ID and cause the later correctly signed delivery to be rejected.
 */
async function recordRejectedEvent(merchantId: string, orderId: string, signal: PaymentSignal) {
  await prisma.labWebhookEvent.create({
    data: {
      merchantId,
      orderId,
      eventId: `rejected_${randomToken(18)}`,
      type: signal.claimedStatus,
      payload: {
        ...webhookPayload(orderId, signal),
        source: signal.source,
        rejectedEventIdSupplied: Boolean(signal.eventId),
      },
      processedAt: null,
    },
  });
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
  // PAID is intentionally absent: only a verified webhook may perform that transition.
  PENDING: ['FAILED', 'CANCELLED'],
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
  const changed = await prisma.labOrder.updateMany({
    where: { id: order.id, merchantId: merchant.id, status: order.status },
    data: { status: to },
  });
  return changed.count === 1
    ? { applied: true }
    : { applied: false, reason: 'INVALID_TRANSITION' };
}

export type FulfilOutcome = { released: true } | { released: false; reason: 'PAYMENT_NOT_VERIFIED' };

/** PP-009: fulfilment must never release before the order's own payment record is verified PAID. */
export async function attemptFulfil(merchant: LabMerchant, order: LabOrder): Promise<FulfilOutcome> {
  if (!merchant.insecureMode && order.status !== 'PAID') {
    return { released: false, reason: 'PAYMENT_NOT_VERIFIED' };
  }
  const changed = await prisma.labOrder.updateMany({
    where: { id: order.id, merchantId: merchant.id, status: order.status },
    data: { status: 'FULFILLED', fulfilledAt: new Date() },
  });
  return changed.count === 1
    ? { released: true }
    : { released: false, reason: 'PAYMENT_NOT_VERIFIED' };
}

export interface ReconciliationMismatch {
  orderId: string;
  reason: 'PAID_WITHOUT_PROCESSED_EVENT' | 'MULTIPLE_PROCESSED_EVENTS' | 'EVENT_TRANSACTION_MISMATCH';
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
    if (processed.length !== 1) {
      mismatches.push({ orderId: order.id, reason: 'MULTIPLE_PROCESSED_EVENTS' });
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
