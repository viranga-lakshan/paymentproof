import { describe, expect, it } from 'vitest';
import { runRaceConditionTests } from '../src/modules/deep-scan-requests/race-condition-tests';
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

describe('race-condition tests', () => {
  it('returns NOT_TESTED and sends nothing when activeTamperingAuthorized is false', async () => {
    const result = await runRaceConditionTests({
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
    const result = await runRaceConditionTests({
      baseUrl: 'https://example.invalid',
      approvedScope: ['example.invalid'],
      activeTamperingAuthorized: true,
    });
    expect(result.requestsSent).toBe(0);
    expect(result.findings.some((f) => f.code === 'RACE_CONDITION_ENDPOINT_NOT_CONFIGURED')).toBe(true);
  });

  it('confirms a TOCTOU race when the backend checks-then-sets non-atomically', async () => {
    let used = false;
    // Barrier so the TOCTOU window is reproduced deterministically rather than
    // depending on event-loop scheduling: hold every concurrent request after
    // it has read the flag until all three have read it (or a short fallback
    // timeout), then release them together. A genuinely non-atomic
    // check-then-act backend behaves exactly this way under load.
    let arrived = 0;
    let release!: () => void;
    const barrier = new Promise<void>((resolve) => { release = resolve; });
    const fallback = setTimeout(() => release(), 1500);
    fallback.unref?.();
    const site = await startLabSite(async (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (u.pathname !== '/cart/apply-coupon') { res.writeHead(404).end(); return; }
      const body = await readJsonBody(req);
      if (body.couponCode !== 'TESTCODE10') { res.writeHead(400).end('{"applied":false}'); return; }
      // Vulnerable: check-then-act with an await in between lets concurrent
      // requests interleave before the flag is actually set.
      const alreadyUsed = used;
      arrived += 1;
      if (arrived >= 3) { clearTimeout(fallback); release(); }
      await barrier;
      if (alreadyUsed) {
        res.writeHead(400, { 'content-type': 'application/json' }).end('{"applied":false}');
        return;
      }
      used = true;
      res.writeHead(200, { 'content-type': 'application/json' }).end('{"applied":true,"discount":10}');
    });
    try {
      const result = await runRaceConditionTests({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        couponApplyPath: '/cart/apply-coupon',
        couponTestCode: 'TESTCODE10',
        activeTamperingAuthorized: true,
      });
      const finding = result.findings.find((f) => f.code === 'COUPON_RACE_CONDITION_CONFIRMED');
      expect(finding).toBeDefined();
      expect(finding?.classification).toBe('CONFIRMED');
      expect(result.requestsSent).toBe(3);
    } finally {
      await site.close();
    }
  });

  it('does not confirm a race when the backend atomically checks-and-sets', async () => {
    let used = false;
    const site = await startLabSite(async (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (u.pathname !== '/cart/apply-coupon') { res.writeHead(404).end(); return; }
      const body = await readJsonBody(req);
      if (body.couponCode !== 'TESTCODE10') { res.writeHead(400).end('{"applied":false}'); return; }
      // Safe: check-and-set happens synchronously with no await in between,
      // so concurrent requests cannot interleave on Node's single event loop.
      if (used) {
        res.writeHead(400, { 'content-type': 'application/json' }).end('{"applied":false}');
        return;
      }
      used = true;
      res.writeHead(200, { 'content-type': 'application/json' }).end('{"applied":true,"discount":10}');
    });
    try {
      const result = await runRaceConditionTests({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        couponApplyPath: '/cart/apply-coupon',
        couponTestCode: 'TESTCODE10',
        activeTamperingAuthorized: true,
      });
      expect(result.findings.some((f) => f.code === 'COUPON_RACE_CONDITION_CONFIRMED')).toBe(false);
    } finally {
      await site.close();
    }
  });
});
