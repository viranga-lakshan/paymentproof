import { describe, expect, it } from 'vitest';
import { runWebhookSecurityTests } from '../src/modules/deep-scan-requests/webhook-security-tests';
import { startLabSite } from './helpers';

describe('webhook security tests', () => {
  it('returns NOT_TESTED and sends nothing when activeTamperingAuthorized is false', async () => {
    const result = await runWebhookSecurityTests({
      baseUrl: 'https://example.invalid',
      approvedScope: ['example.invalid'],
      webhookEndpointPath: '/webhooks/stripe',
      activeTamperingAuthorized: false,
    });
    expect(result.requestsSent).toBe(0);
    expect(result.findings).toHaveLength(0);
  });

  it('returns NOT_TESTED and sends nothing when no webhookEndpointPath is configured', async () => {
    const result = await runWebhookSecurityTests({
      baseUrl: 'https://example.invalid',
      approvedScope: ['example.invalid'],
      activeTamperingAuthorized: true,
    });
    expect(result.requestsSent).toBe(0);
    expect(result.findings.some((f) => f.code === 'WEBHOOK_ENDPOINT_NOT_CONFIGURED')).toBe(true);
  });

  it('flags a webhook endpoint that accepts unsigned, forged, and replayed events', async () => {
    const site = await startLabSite((req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (u.pathname !== '/webhooks/stripe') { res.writeHead(404).end(); return; }
      // Vulnerable: never checks the signature header at all.
      res.writeHead(200, { 'content-type': 'application/json' }).end('{"received":true}');
    });
    try {
      const result = await runWebhookSecurityTests({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        webhookEndpointPath: '/webhooks/stripe',
        activeTamperingAuthorized: true,
      });
      expect(result.findings.some((f) => f.code === 'WEBHOOK_NO_SIGNATURE_ACCEPTED')).toBe(true);
      expect(result.findings.some((f) => f.code === 'WEBHOOK_INVALID_SIGNATURE_ACCEPTED')).toBe(true);
      expect(result.findings.some((f) => f.code === 'WEBHOOK_REPLAY_ACCEPTED')).toBe(true);
      expect(result.findings.every((f) => f.classification === 'POTENTIAL')).toBe(true);
      expect(result.requestsSent).toBe(4);
    } finally {
      await site.close();
    }
  });

  it('does not flag a webhook endpoint that rejects every unsigned/forged request', async () => {
    const site = await startLabSite((req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (u.pathname !== '/webhooks/stripe') { res.writeHead(404).end(); return; }
      // Properly defended: rejects anything without the one real (never-leaked) secret value.
      const sig = req.headers['x-webhook-signature'];
      if (sig === 'the-real-secret-this-module-never-has') {
        res.writeHead(200, { 'content-type': 'application/json' }).end('{"received":true}');
      } else {
        res.writeHead(401, { 'content-type': 'application/json' }).end('{"error":"invalid signature"}');
      }
    });
    try {
      const result = await runWebhookSecurityTests({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        webhookEndpointPath: '/webhooks/stripe',
        activeTamperingAuthorized: true,
      });
      expect(result.findings).toHaveLength(0);
    } finally {
      await site.close();
    }
  });
});
