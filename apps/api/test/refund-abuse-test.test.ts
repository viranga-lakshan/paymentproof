import { describe, expect, it } from 'vitest';
import { runRefundAbuseTest } from '../src/modules/deep-scan-requests/refund-abuse-test';
import { startLabSite } from './helpers';

function readJson(req: import('node:http').IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => { try { resolve(JSON.parse(raw || '{}')); } catch { resolve({}); } });
  });
}

describe('refund-logic abuse test', () => {
  it('returns NOT_TESTED when activeTamperingAuthorized is false', async () => {
    const result = await runRefundAbuseTest({
      baseUrl: 'https://example.invalid',
      approvedScope: ['example.invalid'],
      refundRequestPath: '/refunds',
      refundTestOrderReference: 'ORD-TEST-1',
      activeTamperingAuthorized: false,
    });
    expect(result.requestsSent).toBe(0);
    expect(result.findings).toHaveLength(0);
  });

  it('returns NOT_TESTED when not configured', async () => {
    const result = await runRefundAbuseTest({
      baseUrl: 'https://example.invalid',
      approvedScope: ['example.invalid'],
      activeTamperingAuthorized: true,
    });
    expect(result.requestsSent).toBe(0);
    expect(result.findings.some((f) => f.code === 'REFUND_ENDPOINT_NOT_CONFIGURED')).toBe(true);
  });

  it('CONFIRMS over-amount and double-refund on a vulnerable endpoint', async () => {
    const site = await startLabSite(async (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (u.pathname === '/refunds' && req.method === 'POST') {
        await readJson(req);
        // Vulnerable: accepts any amount and has no idempotency.
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ success: true, refundId: 'rf_123' }));
        return;
      }
      res.writeHead(404).end();
    });
    try {
      const result = await runRefundAbuseTest({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        refundRequestPath: '/refunds',
        refundTestOrderReference: 'ORD-TEST-1',
        refundOrderTotal: 100,
        activeTamperingAuthorized: true,
      });
      expect(result.findings.find((f) => f.code === 'REFUND_AMOUNT_NOT_VALIDATED')?.classification).toBe('CONFIRMED');
      expect(result.findings.find((f) => f.code === 'REFUND_DOUBLE_REQUEST_ACCEPTED')?.classification).toBe('CONFIRMED');
    } finally {
      await site.close();
    }
  });

  it('does NOT flag an endpoint that rejects over-amount and duplicate refunds', async () => {
    let refunded = 0;
    const site = await startLabSite(async (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (u.pathname === '/refunds' && req.method === 'POST') {
        const body = await readJson(req);
        const amount = Number(body.amount ?? 0);
        if (amount > 100) { res.writeHead(422, { 'content-type': 'application/json' }).end(JSON.stringify({ success: false, error: 'amount exceeds order total' })); return; }
        if (refunded > 0) { res.writeHead(409, { 'content-type': 'application/json' }).end(JSON.stringify({ success: false, error: 'already refunded' })); return; }
        refunded += 1;
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ success: true, refundId: 'rf_1' }));
        return;
      }
      res.writeHead(404).end();
    });
    try {
      const result = await runRefundAbuseTest({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        refundRequestPath: '/refunds',
        refundTestOrderReference: 'ORD-TEST-1',
        refundOrderTotal: 100,
        activeTamperingAuthorized: true,
      });
      expect(result.findings.some((f) => f.code === 'REFUND_AMOUNT_NOT_VALIDATED')).toBe(false);
      expect(result.findings.some((f) => f.code === 'REFUND_DOUBLE_REQUEST_ACCEPTED')).toBe(false);
    } finally {
      await site.close();
    }
  });

  it('is BLOCKED by the guard against a charge/capture path', async () => {
    const result = await runRefundAbuseTest({
      baseUrl: 'https://example.invalid',
      approvedScope: ['example.invalid'],
      refundRequestPath: '/payment/capture',
      refundTestOrderReference: 'ORD-TEST-1',
      refundOrderTotal: 100,
      activeTamperingAuthorized: true,
    });
    // Both checks attempt the guarded path and record a guard block in `tested`.
    expect(result.findings.some((f) => f.classification === 'CONFIRMED')).toBe(false);
    expect(JSON.stringify(result.tested)).toMatch(/ProductionSafetyGuard blocked/);
  });
});
