import { describe, expect, it } from 'vitest';
import { runCouponAbuseTest } from '../src/modules/deep-scan-requests/coupon-abuse-test';
import { startLabSite } from './helpers';

function readJsonBody(req: import('node:http').IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve) => {
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      try { resolve(JSON.parse(raw || '{}')); } catch { resolve({}); }
    });
  });
}

describe('coupon abuse test', () => {
  it('returns NOT_TESTED and sends nothing when activeTamperingAuthorized is false', async () => {
    const result = await runCouponAbuseTest({
      baseUrl: 'https://example.invalid',
      approvedScope: ['example.invalid'],
      couponApplyPath: '/cart/apply-coupon',
      couponTestCode: 'TESTCODE10',
      activeTamperingAuthorized: false,
    });
    expect(result.requestsSent).toBe(0);
    expect(result.findings).toHaveLength(0);
  });

  it('returns NOT_TESTED and sends nothing when no couponApplyPath/couponTestCode is configured', async () => {
    const result = await runCouponAbuseTest({
      baseUrl: 'https://example.invalid',
      approvedScope: ['example.invalid'],
      activeTamperingAuthorized: true,
    });
    expect(result.requestsSent).toBe(0);
    expect(result.findings.some((f) => f.code === 'COUPON_ENDPOINT_NOT_CONFIGURED')).toBe(true);
  });

  it('confirms double redemption on a backend that applies the same code twice', async () => {
    const site = await startLabSite(async (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (u.pathname !== '/cart/apply-coupon') { res.writeHead(404).end(); return; }
      const body = await readJsonBody(req);
      // Vulnerable: no redemption tracking, applies the discount every time.
      if (body.couponCode === 'TESTCODE10') {
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ applied: true, discount: 10 }));
      } else {
        res.writeHead(400, { 'content-type': 'application/json' }).end('{"applied":false}');
      }
    });
    try {
      const result = await runCouponAbuseTest({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        couponApplyPath: '/cart/apply-coupon',
        couponTestCode: 'TESTCODE10',
        activeTamperingAuthorized: true,
      });
      const finding = result.findings.find((f) => f.code === 'COUPON_DOUBLE_REDEMPTION_CONFIRMED');
      expect(finding).toBeDefined();
      expect(finding?.classification).toBe('CONFIRMED');
      expect(result.requestsSent).toBe(2);
    } finally {
      await site.close();
    }
  });

  it('does not confirm anything on a backend that rejects a repeat redemption', async () => {
    let redeemed = false;
    const site = await startLabSite(async (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (u.pathname !== '/cart/apply-coupon') { res.writeHead(404).end(); return; }
      const body = await readJsonBody(req);
      if (body.couponCode === 'TESTCODE10' && !redeemed) {
        redeemed = true;
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ applied: true, discount: 10 }));
      } else {
        res.writeHead(400, { 'content-type': 'application/json' }).end(JSON.stringify({ applied: false, error: 'already redeemed' }));
      }
    });
    try {
      const result = await runCouponAbuseTest({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        couponApplyPath: '/cart/apply-coupon',
        couponTestCode: 'TESTCODE10',
        activeTamperingAuthorized: true,
      });
      expect(result.findings.some((f) => f.code === 'COUPON_DOUBLE_REDEMPTION_CONFIRMED')).toBe(false);
    } finally {
      await site.close();
    }
  });
});
