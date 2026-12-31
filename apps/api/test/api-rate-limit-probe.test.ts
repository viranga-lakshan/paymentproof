import { describe, expect, it } from 'vitest';
import { runApiRateLimitProbe } from '../src/modules/deep-scan-requests/api-rate-limit-probe';
import { startLabSite } from './helpers';

describe('API rate-limit probe', () => {
  it('reports no rate limiting observed on a sensitive endpoint that never throttles', async () => {
    const site = await startLabSite((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: true }));
    });
    try {
      const result = await runApiRateLimitProbe({
        targetUrl: site.url,
        policy: { allowedHostPatterns: ['127.0.0.1'], allowPrivateNetworks: true },
        candidateEndpoints: ['/api/auth/login'],
      });
      const finding = result.findings.find((f) => f.code === 'API_NO_RATE_LIMITING_OBSERVED');
      expect(finding).toBeDefined();
      expect(finding?.classification).toBe('POTENTIAL');
      expect(result.requestsSent).toBe(12);
    } finally {
      await site.close();
    }
  }, 15_000);

  it('reports rate limiting observed when the backend returns 429', async () => {
    let count = 0;
    const site = await startLabSite((req, res) => {
      count += 1;
      if (count > 3) {
        res.writeHead(429, { 'retry-after': '1' }).end();
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: true }));
    });
    try {
      const result = await runApiRateLimitProbe({
        targetUrl: site.url,
        policy: { allowedHostPatterns: ['127.0.0.1'], allowPrivateNetworks: true },
        candidateEndpoints: ['/api/account/login'],
      });
      expect(result.findings.some((f) => f.code === 'API_RATE_LIMITING_OBSERVED')).toBe(true);
      expect(result.findings.some((f) => f.code === 'API_NO_RATE_LIMITING_OBSERVED')).toBe(false);
    } finally {
      await site.close();
    }
  }, 15_000);

  it('is NOT_TESTED when no candidate endpoints are discovered', async () => {
    const result = await runApiRateLimitProbe({
      targetUrl: 'https://example.invalid',
      policy: { allowedHostPatterns: ['example.invalid'] },
      candidateEndpoints: [],
    });
    expect(result.requestsSent).toBe(0);
    expect(result.tested).toHaveLength(0);
  });

  it('probes at most 2 endpoints even when many are discovered', async () => {
    const site = await startLabSite((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ok: true }));
    });
    try {
      const result = await runApiRateLimitProbe({
        targetUrl: site.url,
        policy: { allowedHostPatterns: ['127.0.0.1'], allowPrivateNetworks: true },
        candidateEndpoints: ['/login', '/auth/signin', '/account/me', '/users/profile', '/orders'],
      });
      expect(result.tested).toHaveLength(2);
    } finally {
      await site.close();
    }
  }, 15_000);
});
