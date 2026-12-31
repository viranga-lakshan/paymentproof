import { describe, expect, it } from 'vitest';
import {
  captureSanitizedBody,
  classifyProductionRequest,
  isValidLuhn,
  looksLikeCardNumber,
  looksLikeCvv,
  looksLikeOtp,
  redactFormEncodedBody,
  redactJsonRecursive,
  redactSensitiveText,
} from '../src/modules/deep-scan-requests/production-safety-guard';

describe('redaction and HTTP evidence body-capture utilities', () => {
  it('validates card numbers with Luhn and flags CVV/OTP by field name + shape', () => {
    expect(isValidLuhn('4111111111111111')).toBe(true);
    expect(isValidLuhn('4111111111111112')).toBe(false);
    expect(looksLikeCardNumber('4111 1111 1111 1111')).toBe(true);
    expect(looksLikeCardNumber('1234567890123456')).toBe(false); // fails Luhn
    expect(looksLikeCardNumber('12345')).toBe(false); // too short

    expect(looksLikeCvv('cvv', '123')).toBe(true);
    expect(looksLikeCvv('securityCode', '4321')).toBe(true);
    expect(looksLikeCvv('quantity', '123')).toBe(false);

    expect(looksLikeOtp('otp', '482913')).toBe(true);
    expect(looksLikeOtp('oneTimeCode', '1234')).toBe(true);
    expect(looksLikeOtp('productId', '482913')).toBe(false);
  });

  it('recursively redacts JSON by key name and value shape while preserving non-sensitive commerce fields', () => {
    const input = {
      productId: 'sku-123',
      unitPrice: 49.99,
      quantity: 2,
      currency: 'USD',
      orderStatus: 'FULFILLED',
      paymentStatus: 'PAID',
      cardNumber: '4111111111111111',
      cvv: '123',
      otp: '482913',
      customer: {
        password: 'super-secret',
        apiKey: 'sk_live_abcdef1234567890',
        authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig',
        email: 'victim@example.com',
        nested: { sessionCookie: 'abc123', note: 'plain text note' },
      },
      lineItems: [{ sku: 'a', price: 10 }, { sku: 'b', price: 20 }],
    };
    const redacted = redactJsonRecursive(input) as Record<string, unknown>;

    // Preserved, non-sensitive commerce evidence
    expect(redacted.productId).toBe('sku-123');
    expect(redacted.unitPrice).toBe(49.99);
    expect(redacted.quantity).toBe(2);
    expect(redacted.currency).toBe('USD');
    expect(redacted.orderStatus).toBe('FULFILLED');
    expect(redacted.paymentStatus).toBe('PAID');
    expect(Array.isArray(redacted.lineItems)).toBe(true);
    expect((redacted.lineItems as Array<Record<string, unknown>>)[0]!.price).toBe(10);

    // Redacted by key name
    expect(redacted.cardNumber).not.toBe('4111111111111111');
    expect(redacted.cvv).toBe('[REDACTED]');
    expect(redacted.otp).toBe('[REDACTED]');
    const customer = redacted.customer as Record<string, unknown>;
    expect(customer.password).toBe('[REDACTED]');
    expect(customer.apiKey).toBe('[REDACTED]');
    expect(String(customer.authorization)).not.toContain('sig');
    expect(String(customer.email)).not.toContain('victim@example.com');
    const nested = customer.nested as Record<string, unknown>;
    expect(nested.sessionCookie).toBe('[REDACTED]');
    expect(nested.note).toBe('plain text note');

    const serialized = JSON.stringify(redacted);
    expect(serialized).not.toContain('4111111111111111');
    expect(serialized).not.toContain('super-secret');
    expect(serialized).not.toContain('victim@example.com');
  });

  it('redacts form-urlencoded bodies by key and value while leaving plain fields intact', () => {
    const redacted = redactFormEncodedBody('productId=sku-1&quantity=2&password=hunter2&cardNumber=4111111111111111');
    expect(redacted).toContain('productId=sku-1');
    expect(redacted).toContain('quantity=2');
    expect(redacted).not.toContain('hunter2');
    expect(redacted).not.toContain('4111111111111111');
  });

  it('redacts bare Luhn-valid card numbers and CVV-shaped text in free text', () => {
    const redacted = redactSensitiveText('Card: 4111 1111 1111 1111 exp 12/30');
    expect(redacted).not.toContain('4111 1111 1111 1111');
    expect(redacted).toContain('[REDACTED_CARD]');
  });

  it('captureSanitizedBody enforces content-type allow-listing, size limits, and multipart field-name-only capture', () => {
    const jsonCap = captureSanitizedBody(JSON.stringify({ price: 10, password: 'secret' }), 'application/json; charset=utf-8');
    expect(jsonCap.captured).toBe(true);
    expect(jsonCap.redactionApplied).toBe(true);
    expect(jsonCap.sanitizedBody).toContain('"price":10');
    expect(jsonCap.sanitizedBody).not.toContain('secret');

    const formCap = captureSanitizedBody('quantity=3&token=abc123', 'application/x-www-form-urlencoded');
    expect(formCap.captured).toBe(true);
    expect(formCap.sanitizedBody).toContain('quantity=3');
    expect(formCap.sanitizedBody).not.toContain('abc123');

    const multipartBody = '--boundary\r\nContent-Disposition: form-data; name="receipt"; filename="x.png"\r\n\r\n<binary bytes>\r\n--boundary--';
    const multipartCap = captureSanitizedBody(multipartBody, 'multipart/form-data; boundary=boundary');
    expect(multipartCap.captured).toBe(true);
    expect(multipartCap.sanitizedBody).toContain('receipt');
    expect(multipartCap.sanitizedBody).not.toContain('<binary bytes>');

    const binaryCap = captureSanitizedBody('\x00\x01binarydata', 'application/octet-stream');
    expect(binaryCap.captured).toBe(false);

    const oversized = JSON.stringify({ data: 'x'.repeat(10_000) });
    const truncatedCap = captureSanitizedBody(oversized, 'application/json');
    expect(truncatedCap.captured).toBe(true);
    expect(truncatedCap.truncated).toBe(true);
    expect(truncatedCap.sanitizedBody!.length).toBeLessThanOrEqual(2_000);

    expect(captureSanitizedBody(null, 'application/json').captured).toBe(false);
    expect(captureSanitizedBody('', 'application/json').captured).toBe(false);
  });

  it('only authorizes active-tampering POSTs to cart/basket paths, and never checkout/payment/webhook paths regardless of purpose', () => {
    const opts = { purpose: 'authorized_staging_cart_tampering' as const };

    const cartDecision = classifyProductionRequest('https://shop.example.test/api/cart/items', 'POST', opts);
    expect(cartDecision.classification).toBe('AUTHORIZED_ACTIVE_MUTATION');
    expect(cartDecision.allowed).toBe(true);

    const basketDecision = classifyProductionRequest('https://shop.example.test/api/basket', 'POST', opts);
    expect(basketDecision.classification).toBe('AUTHORIZED_ACTIVE_MUTATION');
    expect(basketDecision.allowed).toBe(true);

    // Hard floor: checkout/payment/webhook/refund paths stay blocked even with the authorized purpose.
    for (const path of ['/api/checkout/submit', '/api/payment/charge', '/api/webhook/stripe', '/api/cart/refund']) {
      const decision = classifyProductionRequest(`https://shop.example.test${path}`, 'POST', opts);
      expect(decision.classification).toBe('BLOCKED_IN_PRODUCTION');
      expect(decision.allowed).toBe(false);
    }

    // Non-cart paths are blocked too, even without any payment keyword.
    const otherDecision = classifyProductionRequest('https://shop.example.test/api/profile', 'POST', opts);
    expect(otherDecision.classification).toBe('BLOCKED_IN_PRODUCTION');
    expect(otherDecision.allowed).toBe(false);

    // Without the purpose option, the same cart POST is blocked like any other mutation.
    const unauthorized = classifyProductionRequest('https://shop.example.test/api/cart/items', 'POST');
    expect(unauthorized.classification).toBe('BLOCKED_IN_PRODUCTION');
    expect(unauthorized.allowed).toBe(false);

    // Only POST is ever authorized through this purpose; other mutating methods stay blocked.
    const putDecision = classifyProductionRequest('https://shop.example.test/api/cart/items', 'PUT', opts);
    expect(putDecision.classification).toBe('BLOCKED_IN_PRODUCTION');
    expect(putDecision.allowed).toBe(false);
  });
});
