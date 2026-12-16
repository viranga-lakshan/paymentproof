import { prisma } from '@paymentproof/database';
import express, { Router } from 'express';
import { randomToken } from '@paymentproof/security-utils';
import { attemptMarkPaid, signPayload } from '../lab-merchant/service';
import { verifyPayHereNotification, verifyStripeWebhook } from './provider-adapters';

export const paymentProviderWebhookRouter = Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

async function settleVerifiedProviderPayment(input: {
  orderId: string;
  eventId: string;
  transactionId: string;
  amountCents: number;
  currency: string;
}) {
  if (!UUID_RE.test(input.orderId)) return { accepted: false, reason: 'ORDER_NOT_FOUND' };
  const order = await prisma.labOrder.findUnique({ where: { id: input.orderId }, include: { merchant: true } });
  if (!order) return { accepted: false, reason: 'ORDER_NOT_FOUND' };
  const payload = {
    orderId: order.id,
    eventId: input.eventId,
    type: 'SUCCEEDED' as const,
    amountCents: input.amountCents,
    currency: input.currency.toUpperCase(),
    transactionId: input.transactionId,
  };
  const signature = signPayload(order.merchant.webhookSecret, payload);
  const outcome = await attemptMarkPaid(order.merchant, order, {
    source: 'WEBHOOK',
    signature,
    claimedStatus: 'SUCCEEDED',
    claimedAmountCents: input.amountCents,
    claimedCurrency: input.currency.toUpperCase(),
    transactionId: input.transactionId,
    eventId: input.eventId,
  });
  return { accepted: outcome.paid, reason: outcome.paid ? 'PAID' : outcome.reason };
}

paymentProviderWebhookRouter.post('/stripe', express.raw({ type: 'application/json', limit: '1mb' }), async (req, res) => {
  if (!Buffer.isBuffer(req.body)) return res.status(400).json({ error: 'RAW_BODY_REQUIRED' });
  const verified = verifyStripeWebhook(req.body, req.header('stripe-signature'));
  if (!verified.valid || !verified.event) return res.status(400).json({ error: 'INVALID_STRIPE_SIGNATURE' });
  const event = verified.event;
  if (event.type !== 'checkout.session.completed' && event.type !== 'checkout.session.async_payment_succeeded') {
    return res.status(200).json({ received: true, ignored: true });
  }
  const data = event.data && typeof event.data === 'object' ? event.data as Record<string, unknown> : {};
  const session = data.object && typeof data.object === 'object' ? data.object as Record<string, unknown> : {};
  const metadata = session.metadata && typeof session.metadata === 'object' ? session.metadata as Record<string, unknown> : {};
  if (session.payment_status !== 'paid') return res.status(200).json({ received: true, unpaid: true });
  const orderId = String(metadata.orderId ?? session.client_reference_id ?? '');
  const amountCents = Number(session.amount_total);
  const currency = String(session.currency ?? '').toUpperCase();
  const transactionId = String(session.payment_intent ?? session.id ?? '');
  if (!orderId || !Number.isSafeInteger(amountCents) || amountCents < 1 || !currency || !transactionId) {
    return res.status(400).json({ error: 'INVALID_CHECKOUT_EVENT' });
  }
  const result = await settleVerifiedProviderPayment({
    orderId, eventId: String(event.id ?? randomToken(12)), transactionId, amountCents, currency,
  });
  return res.status(200).json({ received: true, settlement: result.reason });
});

paymentProviderWebhookRouter.post('/payhere', express.urlencoded({ extended: false, limit: '32kb' }), async (req, res) => {
  const body = req.body as Record<string, unknown>;
  if (!body || typeof body !== 'object' || !verifyPayHereNotification(body)) {
    return res.status(400).json({ error: 'INVALID_PAYHERE_SIGNATURE' });
  }
  if (String(body.status_code) !== '2') return res.status(200).json({ received: true, ignored: true });
  const amount = Number(body.payhere_amount);
  const amountCents = Math.round(amount * 100);
  const orderId = String(body.order_id ?? '');
  const currency = String(body.payhere_currency ?? '').toUpperCase();
  const transactionId = String(body.payment_id ?? '');
  if (!orderId || !Number.isSafeInteger(amountCents) || amountCents < 1 || !currency || !transactionId) {
    return res.status(400).json({ error: 'INVALID_PAYHERE_EVENT' });
  }
  const result = await settleVerifiedProviderPayment({
    orderId,
    eventId: `payhere:${transactionId}`,
    transactionId,
    amountCents,
    currency,
  });
  return res.status(200).json({ received: true, settlement: result.reason });
});
