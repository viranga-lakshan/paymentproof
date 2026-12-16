import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { config } from '../../config/env';

function md5(value: string): string {
  return createHash('md5').update(value).digest('hex').toUpperCase();
}
const HEX_RE = /^[0-9a-f]+$/i;

export function equalHex(a: string, b: string): boolean {
  if (a.length === 0 || a.length !== b.length || a.length % 2 !== 0 || !HEX_RE.test(a) || !HEX_RE.test(b)) {
    return false;
  }
  const left = Buffer.from(a.toLowerCase(), 'hex');
  const right = Buffer.from(b.toLowerCase(), 'hex');
  return left.length === right.length && timingSafeEqual(left, right);
}
function localReturnUrl(path: string): string {
  const origin = new URL(config().APP_ORIGIN);
  const result = new URL(path, origin);
  if (result.origin !== origin.origin) throw new Error('Payment return URL must stay on APP_ORIGIN');
  return result.toString();
}

export async function createStripeSandboxCheckout(input: { orderId: string; amountCents: number; currency: string }) {
  const cfg = config();
  if (!cfg.STRIPE_SECRET_KEY?.startsWith('sk_test_')) throw new Error('Configure a Stripe test-mode secret key (sk_test_...)');
  const form = new URLSearchParams({
    mode: 'payment',
    success_url: localReturnUrl(`/payment-security?payment=success&order=${encodeURIComponent(input.orderId)}&session_id={CHECKOUT_SESSION_ID}`),
    cancel_url: localReturnUrl(`/payment-security?payment=cancelled&order=${encodeURIComponent(input.orderId)}`),
    client_reference_id: input.orderId,
    'metadata[orderId]': input.orderId,
    'line_items[0][price_data][currency]': input.currency.toLowerCase(),
    'line_items[0][price_data][unit_amount]': String(input.amountCents),
    'line_items[0][price_data][product_data][name]': 'PaymentProof sandbox security test',
    'line_items[0][quantity]': '1',
  });
  const response = await fetch('https://api.stripe.com/v1/checkout/sessions', {
    method: 'POST',
    headers: { authorization: `Bearer ${cfg.STRIPE_SECRET_KEY}`, 'content-type': 'application/x-www-form-urlencoded' },
    body: form,
    signal: AbortSignal.timeout(10_000),
  });
  const data = await response.json() as { id?: string; url?: string; error?: { message?: string } };
  if (!response.ok || !data.url || !data.id) throw new Error(data.error?.message ?? 'Stripe sandbox checkout creation failed');
  return { provider: 'STRIPE_SANDBOX', checkoutId: data.id, checkoutUrl: data.url };
}

export function createPayHereSandboxCheckout(input: { orderId: string; amountCents: number; currency: string; itemName?: string }) {
  const cfg = config();
  if (!cfg.PAYHERE_MERCHANT_ID || !cfg.PAYHERE_MERCHANT_SECRET || !cfg.PAYHERE_NOTIFY_URL) {
    throw new Error('Configure PayHere sandbox merchant ID, secret and public HTTPS notify URL');
  }
  const notifyUrl = new URL(cfg.PAYHERE_NOTIFY_URL);
  if (notifyUrl.protocol !== 'https:' || notifyUrl.hostname === 'localhost' || notifyUrl.hostname.endsWith('.localhost') || notifyUrl.search || notifyUrl.hash || !notifyUrl.pathname.endsWith('/api/v1/payment-lab/webhooks/payhere')) {
    throw new Error('PAYHERE_NOTIFY_URL must be a public HTTPS URL ending in /api/v1/payment-lab/webhooks/payhere');
  }
  const amount = (input.amountCents / 100).toFixed(2);
  const currency = input.currency.toUpperCase();
  const secretHash = md5(cfg.PAYHERE_MERCHANT_SECRET);
  const hash = md5(cfg.PAYHERE_MERCHANT_ID + input.orderId + amount + currency + secretHash);
  return {
    provider: 'PAYHERE_SANDBOX',
    checkoutUrl: 'https://sandbox.payhere.lk/pay/checkout',
    fields: {
      merchant_id: cfg.PAYHERE_MERCHANT_ID,
      return_url: localReturnUrl(`/payment-security?payment=success&order=${encodeURIComponent(input.orderId)}`),
      cancel_url: localReturnUrl(`/payment-security?payment=cancelled&order=${encodeURIComponent(input.orderId)}`),
      notify_url: cfg.PAYHERE_NOTIFY_URL,
      order_id: input.orderId,
      items: input.itemName ?? 'PaymentProof sandbox security test',
      currency,
      amount,
      first_name: 'PaymentProof',
      last_name: 'Sandbox',
      email: 'sandbox@example.test',
      phone: '0000000000',
      address: 'Sandbox',
      city: 'Colombo',
      country: 'Sri Lanka',
      hash,
    },
  };
}

export function verifyStripeWebhook(rawBody: Buffer, signatureHeader: string | undefined): { valid: boolean; event?: Record<string, unknown> } {
  const secret = config().STRIPE_WEBHOOK_SECRET;
  if (!secret || !signatureHeader) return { valid: false };
  const parts = signatureHeader.split(',').map((part) => part.trim().split('=', 2));
  const timestamp = Number(parts.find(([key]) => key === 't')?.[1]);
  const signatures = parts.filter(([key, value]) => key === 'v1' && value).map(([, value]) => value!);
  if (!Number.isFinite(timestamp) || signatures.length === 0 || Math.abs(Date.now() / 1000 - timestamp) > 300) return { valid: false };
  const expected = createHmac('sha256', secret).update(`${timestamp}.`).update(rawBody).digest('hex');
  if (!signatures.some((signature) => equalHex(expected, signature))) return { valid: false };
  try { return { valid: true, event: JSON.parse(rawBody.toString('utf8')) as Record<string, unknown> }; }
  catch { return { valid: false }; }
}

export function verifyPayHereNotification(body: Record<string, unknown>): boolean {
  const cfg = config();
  if (!cfg.PAYHERE_MERCHANT_ID || !cfg.PAYHERE_MERCHANT_SECRET) return false;
  const merchantId = String(body.merchant_id ?? '');
  const orderId = String(body.order_id ?? '');
  const amount = String(body.payhere_amount ?? '');
  const currency = String(body.payhere_currency ?? '');
  const status = String(body.status_code ?? '');
  const signature = String(body.md5sig ?? '');
  if (merchantId !== cfg.PAYHERE_MERCHANT_ID || !orderId || !amount || !currency || !status || !signature) return false;
  const expected = md5(merchantId + orderId + amount + currency + status + md5(cfg.PAYHERE_MERCHANT_SECRET));
  return equalHex(expected, signature);
}
