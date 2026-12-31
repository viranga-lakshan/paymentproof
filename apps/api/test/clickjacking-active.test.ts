import { describe, expect, it } from 'vitest';
import { runClickjackingActiveCheck } from '../src/modules/deep-scan-requests/clickjacking-active';
import { startLabSite } from './helpers';

describe('active clickjacking confirmation', () => {
  it('BLOCKS out-of-scope targets without launching a browser', async () => {
    const result = await runClickjackingActiveCheck({
      targetUrl: 'https://not-approved.invalid/',
      approvedScope: ['example.invalid'],
    });
    expect(result.status).toBe('BLOCKED');
    expect(result.requestsSent).toBe(0);
  });

  it('CONFIRMS framing when the page sends no X-Frame-Options / frame-ancestors', async () => {
    const site = await startLabSite((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' }).end('<html><body><h1>Framable storefront</h1><p>content here</p></body></html>');
    });
    try {
      const result = await runClickjackingActiveCheck({
        targetUrl: site.url,
        approvedScope: ['127.0.0.1'],
        allowPrivateNetworks: true,
      });
      expect(result.status).toBe('COMPLETED');
      expect(result.framingAllowed).toBe(true);
      expect(result.findings.find((f) => f.code === 'CLICKJACKING_FRAMING_CONFIRMED')?.classification).toBe('CONFIRMED');
    } finally {
      await site.close();
    }
  }, 30_000);

  it('does NOT flag a page protected by X-Frame-Options: DENY', async () => {
    const site = await startLabSite((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html', 'x-frame-options': 'DENY' }).end('<html><body><h1>Protected</h1></body></html>');
    });
    try {
      const result = await runClickjackingActiveCheck({
        targetUrl: site.url,
        approvedScope: ['127.0.0.1'],
        allowPrivateNetworks: true,
      });
      expect(result.status).toBe('COMPLETED');
      expect(result.framingAllowed).toBe(false);
      expect(result.findings.some((f) => f.code === 'CLICKJACKING_FRAMING_CONFIRMED')).toBe(false);
    } finally {
      await site.close();
    }
  }, 30_000);
});
