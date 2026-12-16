import { randomToken } from '@paymentproof/security-utils';
import type { LabMerchant } from '@paymentproof/database';
import { attemptFulfil, attemptMarkPaid, attemptTransition, createLabOrder, getOrder, reconcile, signPayload, type PaymentSignal } from './service';

/**
 * Executable PP-001…012 payment-logic/webhook/order-integrity test suite,
 * run against this organization's own mock merchant lab (see service.ts) —
 * never against a real third party's real payment gateway or checkout.
 */

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';

export interface PpTestResult {
  testCode: string;
  name: string;
  status: 'PASSED' | 'FAILED' | 'SKIPPED';
  expectedResult: string;
  observedResult: string;
  severity?: Severity;
  evidence: Record<string, unknown>;
}

function basePayload(order: { amountCents: number; currency: string }) {
  return { claimedAmountCents: order.amountCents, claimedCurrency: order.currency, transactionId: randomToken(8), eventId: randomToken(8) };
}

function signed(merchant: LabMerchant, orderId: string, signal: Omit<PaymentSignal, 'signature'>): PaymentSignal {
  return { ...signal, signature: signPayload(merchant.webhookSecret, { orderId, eventId: signal.eventId, type: signal.claimedStatus, amountCents: signal.claimedAmountCents, currency: signal.claimedCurrency, transactionId: signal.transactionId }) };
}

async function pp001(merchant: LabMerchant): Promise<PpTestResult> {
  const order = await createLabOrder(merchant.id, { amountCents: 5000, currency: 'USD' });
  await attemptMarkPaid(merchant, order, { source: 'FRONTEND_REDIRECT', claimedStatus: 'SUCCEEDED', ...basePayload(order) });
  const after = await getOrder(order.id);
  const passed = after?.status === 'PENDING';
  return {
    testCode: 'PP-001', name: 'Order marked paid from frontend success signal',
    expectedResult: 'A client-side redirect alone must never mark an order paid.',
    observedResult: passed ? 'Order remained PENDING after an unverified frontend signal.' : `Order transitioned to ${after?.status} from a frontend redirect alone.`,
    status: passed ? 'PASSED' : 'FAILED', severity: passed ? undefined : 'CRITICAL',
    evidence: { orderId: order.id, finalStatus: after?.status },
  };
}

async function pp002(merchant: LabMerchant): Promise<PpTestResult> {
  const order = await createLabOrder(merchant.id, { amountCents: 5000, currency: 'USD' });
  await attemptMarkPaid(merchant, order, { source: 'WEBHOOK', signature: 'attacker-forged-signature', claimedStatus: 'SUCCEEDED', ...basePayload(order) });
  const after = await getOrder(order.id);
  const passed = after?.status === 'PENDING';
  return {
    testCode: 'PP-002', name: 'Webhook signature not verified',
    expectedResult: 'A webhook event with an invalid signature must be rejected with no state change.',
    observedResult: passed ? 'Order remained PENDING after a forged-signature webhook.' : `Order transitioned to ${after?.status} despite an invalid signature.`,
    status: passed ? 'PASSED' : 'FAILED', severity: passed ? undefined : 'CRITICAL',
    evidence: { orderId: order.id, finalStatus: after?.status },
  };
}

async function pp003(merchant: LabMerchant): Promise<PpTestResult> {
  const order = await createLabOrder(merchant.id, { amountCents: 10_000, currency: 'USD' });
  // A genuinely, correctly signed event — but for a far smaller amount than the order total.
  const signal = signed(merchant, order.id, { source: 'WEBHOOK', claimedStatus: 'SUCCEEDED', claimedAmountCents: 100, claimedCurrency: 'USD', transactionId: randomToken(8), eventId: randomToken(8) });
  await attemptMarkPaid(merchant, order, signal);
  const after = await getOrder(order.id);
  const passed = after?.status === 'PENDING';
  return {
    testCode: 'PP-003', name: 'Payment amount or currency not validated',
    expectedResult: 'A validly signed event for the wrong amount must not mark the order paid.',
    observedResult: passed ? 'Order remained PENDING when the paid amount did not match the order total.' : `Order transitioned to ${after?.status} despite a $1.00 payment against a $100.00 order.`,
    status: passed ? 'PASSED' : 'FAILED', severity: passed ? undefined : 'HIGH',
    evidence: { orderId: order.id, orderAmountCents: order.amountCents, paidAmountCents: 100 },
  };
}

async function pp004(merchant: LabMerchant): Promise<PpTestResult> {
  const order = await createLabOrder(merchant.id, { amountCents: 5000, currency: 'USD' });
  const signal = signed(merchant, order.id, { source: 'WEBHOOK', claimedStatus: 'SUCCEEDED', claimedAmountCents: order.amountCents, claimedCurrency: order.currency, transactionId: randomToken(8), eventId: 'evt-redelivered' });
  const first = await attemptMarkPaid(merchant, order, signal);
  const refreshed = (await getOrder(order.id)) ?? order;
  const second = await attemptMarkPaid(merchant, refreshed, signal); // provider re-delivers the identical event
  const timesApplied = [first, second].filter((o) => o.paid).length;
  const passed = timesApplied === 1;
  return {
    testCode: 'PP-004', name: 'Duplicate payment events processed',
    expectedResult: 'Re-delivering the same event id must apply the transition exactly once.',
    observedResult: `The event was applied ${timesApplied} time(s) across two deliveries of the same event id.`,
    status: passed ? 'PASSED' : 'FAILED', severity: passed ? undefined : 'MEDIUM',
    evidence: { orderId: order.id, eventId: signal.eventId, timesApplied },
  };
}

async function pp005(merchant: LabMerchant): Promise<PpTestResult> {
  const order = await createLabOrder(merchant.id, { amountCents: 5000, currency: 'USD' });
  const signal = signed(merchant, order.id, { source: 'WEBHOOK', claimedStatus: 'CANCELLED', claimedAmountCents: order.amountCents, claimedCurrency: order.currency, transactionId: randomToken(8), eventId: randomToken(8) });
  await attemptMarkPaid(merchant, order, signal);
  const after = await getOrder(order.id);
  const passed = after?.status === 'PENDING';
  return {
    testCode: 'PP-005', name: 'Failed or cancelled payment authorizes order',
    expectedResult: 'A CANCELLED event must never result in the order becoming PAID.',
    observedResult: passed ? 'Order remained PENDING after a CANCELLED event.' : `Order transitioned to ${after?.status} from a CANCELLED event.`,
    status: passed ? 'PASSED' : 'FAILED', severity: passed ? undefined : 'CRITICAL',
    evidence: { orderId: order.id, finalStatus: after?.status },
  };
}

async function pp006(merchant: LabMerchant): Promise<PpTestResult> {
  const victim = await createLabOrder(merchant.id, { amountCents: 5000, currency: 'USD' });
  const attacker = await createLabOrder(merchant.id, { amountCents: 5000, currency: 'USD' });
  const sharedTxnId = randomToken(10);
  const legit = signed(merchant, victim.id, { source: 'WEBHOOK', claimedStatus: 'SUCCEEDED', claimedAmountCents: victim.amountCents, claimedCurrency: victim.currency, transactionId: sharedTxnId, eventId: randomToken(8) });
  await attemptMarkPaid(merchant, victim, legit);
  // Attacker replays the victim's own (now-consumed) transaction id against their own unpaid order.
  const replay = signed(merchant, attacker.id, { source: 'WEBHOOK', claimedStatus: 'SUCCEEDED', claimedAmountCents: attacker.amountCents, claimedCurrency: attacker.currency, transactionId: sharedTxnId, eventId: randomToken(8) });
  await attemptMarkPaid(merchant, attacker, replay);
  const after = await getOrder(attacker.id);
  const passed = after?.status === 'PENDING';
  return {
    testCode: 'PP-006', name: 'Transaction ID not bound to order context',
    expectedResult: 'A transaction id already consumed by a different order must be rejected.',
    observedResult: passed ? "The attacker's order was not paid by replaying another order's transaction id." : `The attacker's order transitioned to ${after?.status} by replaying another order's transaction id.`,
    status: passed ? 'PASSED' : 'FAILED', severity: passed ? undefined : 'HIGH',
    evidence: { victimOrderId: victim.id, attackerOrderId: attacker.id, reusedTransactionId: sharedTxnId },
  };
}

async function pp007(merchant: LabMerchant): Promise<PpTestResult> {
  const order = await createLabOrder(merchant.id, { amountCents: 5000, currency: 'USD' });
  await attemptTransition(merchant, order, 'CANCELLED');
  const cancelled = (await getOrder(order.id)) ?? order;
  // A cancelled order jumping straight to FULFILLED is not a reachable transition in any valid lifecycle.
  const outcome = await attemptTransition(merchant, cancelled, 'FULFILLED');
  const after = await getOrder(order.id);
  const passed = after?.status !== 'FULFILLED';
  return {
    testCode: 'PP-007', name: 'Invalid order state transition permitted',
    expectedResult: 'CANCELLED -> FULFILLED is not a valid transition and must be rejected.',
    observedResult: passed ? `The forbidden transition was rejected (${outcome.applied ? 'applied' : outcome.reason}).` : 'The forbidden CANCELLED -> FULFILLED transition was applied.',
    status: passed ? 'PASSED' : 'FAILED', severity: passed ? undefined : 'HIGH',
    evidence: { orderId: order.id, finalStatus: after?.status },
  };
}

async function pp008(merchant: LabMerchant): Promise<PpTestResult> {
  const order = await createLabOrder(merchant.id, { amountCents: 5000, currency: 'USD' });
  // Same mechanism as PP-001, framed as the confirmation-page trust decision rather than the order-paid flag itself.
  await attemptMarkPaid(merchant, order, { source: 'FRONTEND_REDIRECT', claimedStatus: 'SUCCEEDED', ...basePayload(order) });
  const after = await getOrder(order.id);
  const passed = after?.status === 'PENDING';
  return {
    testCode: 'PP-008', name: 'Order confirmation trusts browser response',
    expectedResult: 'Confirmation must be derived only from server-verified payment state, never a browser redirect.',
    observedResult: passed ? 'No paid/confirmed state was granted from the browser redirect alone.' : `Order reached ${after?.status} from the browser redirect alone.`,
    status: passed ? 'PASSED' : 'FAILED', severity: passed ? undefined : 'HIGH',
    evidence: { orderId: order.id, finalStatus: after?.status },
  };
}

async function pp009(merchant: LabMerchant): Promise<PpTestResult> {
  const order = await createLabOrder(merchant.id, { amountCents: 5000, currency: 'USD' });
  // Still PENDING — no verified payment exists yet.
  const outcome = await attemptFulfil(merchant, order);
  const after = await getOrder(order.id);
  const passed = after?.status !== 'FULFILLED';
  return {
    testCode: 'PP-009', name: 'Fulfilment released without verified payment',
    expectedResult: 'Fulfilment must refuse to release on an order that is not PAID.',
    observedResult: passed ? `Fulfilment refused to release (${outcome.released ? 'released' : outcome.reason}).` : 'Fulfilment released on an unpaid order.',
    status: passed ? 'PASSED' : 'FAILED', severity: passed ? undefined : 'CRITICAL',
    evidence: { orderId: order.id, finalStatus: after?.status },
  };
}

async function pp010(): Promise<PpTestResult> {
  return {
    testCode: 'PP-010', name: 'Subscription billing integrity weakness',
    expectedResult: 'Subscription plan price/interval must be derived server-side, never trusted from the client.',
    observedResult: 'Not run: the mock merchant lab models one-off orders only; a subscription model is not yet implemented.',
    status: 'SKIPPED',
    evidence: { note: 'Scope limitation — see documentation/testing-methodology.md' },
  };
}

async function pp011(): Promise<PpTestResult> {
  return {
    testCode: 'PP-011', name: 'Payment configuration changes insufficiently controlled',
    expectedResult: 'Changing payment-critical settings requires MFA, a dedicated permission, and leaves an audit record.',
    observedResult: 'Not run automatically: this checks platform-wide MFA/permission/audit configuration rather than a single request-response pair — see documentation/security-model.md for the manual verification checklist.',
    status: 'SKIPPED',
    evidence: { note: 'Scope limitation — verify requireMfa + requirePermission + audit() are present on every settings-changing route.' },
  };
}

async function pp012(merchant: LabMerchant): Promise<PpTestResult> {
  const mismatches = await reconcile(merchant.id);
  const passed = mismatches.length === 0;
  return {
    testCode: 'PP-012', name: 'Transaction reconciliation inconsistency',
    expectedResult: 'Every PAID/FULFILLED order must have exactly one processed webhook event with a matching transaction id.',
    observedResult: passed ? 'All paid orders reconcile cleanly against their webhook event history.' : `${mismatches.length} order(s) failed reconciliation.`,
    status: passed ? 'PASSED' : 'FAILED', severity: passed ? undefined : 'MEDIUM',
    evidence: { mismatches },
  };
}

const RUNNERS: Record<string, (merchant: LabMerchant) => Promise<PpTestResult>> = {
  'PP-001': pp001, 'PP-002': pp002, 'PP-003': pp003, 'PP-004': pp004, 'PP-005': pp005,
  'PP-006': pp006, 'PP-007': pp007, 'PP-008': pp008, 'PP-009': pp009, 'PP-010': () => pp010(), 'PP-011': () => pp011(), 'PP-012': pp012,
};

export const PP_TEST_CODES = Object.keys(RUNNERS);

export async function runPpTest(code: string, merchant: LabMerchant): Promise<PpTestResult> {
  const runner = RUNNERS[code];
  if (!runner) throw new Error(`Unknown payment test code: ${code}`);
  return runner(merchant);
}
