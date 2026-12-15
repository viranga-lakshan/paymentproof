import { describe, expect, it } from 'vitest';
import { publicRiskIndicatorsModule } from './public-risk-indicators';

describe('publicRiskIndicatorsModule', () => {
  it('reports public payment fields as review indicators, not confirmed bypasses', () => {
    const module = publicRiskIndicatorsModule(
      '<form action="/checkout" method="post"><input name="amount"><input name="currency"></form>',
      new URL('https://shop.example/'),
    );
    expect(module.findings.some((f) => f.code === 'CLIENT_SUBMITTED_PAYMENT_FIELDS')).toBe(true);
    expect(module.findings.find((f) => f.code === 'CLIENT_SUBMITTED_PAYMENT_FIELDS')?.confidence).toBe('observed');
  });

  it('flags exposed object identifiers as low-confidence review indicators', () => {
    const module = publicRiskIndicatorsModule(
      '<form action="/orders"><input name="order_id"><input name="user_id"></form>',
      new URL('https://shop.example/'),
    );
    expect(module.findings.some((f) => f.code === 'CLIENT_SUBMITTED_OBJECT_IDENTIFIERS')).toBe(true);
  });

  it('detects HTTPS pages posting forms to HTTP endpoints', () => {
    const module = publicRiskIndicatorsModule(
      '<form action="http://checkout.example/pay" method="post"><input name="email"></form>',
      new URL('https://shop.example/'),
    );
    expect(module.findings.some((f) => f.code === 'HTTPS_FORM_DOWNGRADE')).toBe(true);
  });

  it('does not report payment manipulation when no relevant fields are present', () => {
    const module = publicRiskIndicatorsModule(
      '<form action="/contact"><input name="email"></form>',
      new URL('https://shop.example/'),
    );
    expect(module.findings.some((f) => f.code === 'CLIENT_SUBMITTED_PAYMENT_FIELDS')).toBe(false);
  });
});
