import { randomUUID } from 'node:crypto';
import request from 'supertest';
import { prisma } from '@paymentproof/database';
import { afterEach, describe, expect, it } from 'vitest';
import { resetConfigForTests } from '../src/config/env';
import { runSafeSsrfCallbackAssessment } from '../src/modules/deep-scan-requests/ssrf-callback';
import { startDeepScanWorker } from '../src/modules/deep-scan-requests/worker';
import { createSsrfCallbackApp, hashCallbackToken, validateSsrfCallbackBaseUrl } from '../src/modules/ssrf-callback/routes';
import { call, createApprovedScanRequest, enableMfa, signupWithOrg, startLabSite } from './helpers';

afterEach(() => {
  delete process.env.SSRF_CALLBACK_BASE_URL;
  delete process.env.SSRF_CALLBACK_SECRET;
  delete process.env.SSRF_CALLBACK_TOKEN_TTL;
  resetConfigForTests();
});

describe('SSRF callback verification module', () => {
  it('validates callback base URLs and rejects unsafe/non-HTTPS/internal destinations', () => {
    expect(validateSsrfCallbackBaseUrl('https://quick-tunnel-test.trycloudflare.com/api/v1/ssrf-callback').hostname)
      .toBe('quick-tunnel-test.trycloudflare.com');
    expect(validateSsrfCallbackBaseUrl('https://security.example.com/api/v1/ssrf-callback').hostname)
      .toBe('security.example.com');

    for (const bad of [
      'http://quick-tunnel.trycloudflare.com/api/v1/ssrf-callback',
      'https://127.0.0.1/api/v1/ssrf-callback',
      'https://169.254.169.254/api/v1/ssrf-callback',
      'https://localhost/api/v1/ssrf-callback',
      'https://internal.local/api/v1/ssrf-callback',
      'https://metadata.internal/api/v1/ssrf-callback',
      'https://user:pass@security.example.com/api/v1/ssrf-callback',
      'https://security.example.com/api/v1/ssrf-callback?foo=bar',
      'https://security.example.com/wrong-path',
    ]) {
      expect(() => validateSsrfCallbackBaseUrl(bad), bad).toThrow();
    }
  });

  it('hashes tokens with HMAC-SHA256 when SSRF_CALLBACK_SECRET is set and enforces single-use + expiration', async () => {
    process.env.SSRF_CALLBACK_SECRET = 'local-test-ssrf-secret-32-chars-min';
    resetConfigForTests();

    const owner = await signupWithOrg('SSRF Token Org');
    const reqRecord = await createApprovedScanRequest(owner, {
      websiteUrl: 'https://ssrf-token.example',
      approvedModules: ['SSRF_CALLBACK_SAFE'],
    });

    const sinkApp = createSsrfCallbackApp();
    await request(sinkApp).get('/health').expect(200);

    // Valid single-use token succeeds once, then replay returns 410.
    const rawToken = 'A'.repeat(40);
    const tokenHash = hashCallbackToken(rawToken);
    expect(tokenHash).toMatch(/^[a-f0-9]{64}$/);
    expect(tokenHash).not.toBe(rawToken);

    const cbId = randomUUID();
    await prisma.ssrfCallbackToken.create({
      data: {
        id: cbId,
        organizationId: owner.orgId!,
        requestId: reqRecord.id,
        tokenHash,
        expiresAt: new Date(Date.now() + 60_000),
      },
    });

    await request(sinkApp).get(`/api/v1/ssrf-callback/${rawToken}`).expect(204);
    const afterFirst = await prisma.ssrfCallbackToken.findUniqueOrThrow({ where: { id: cbId } });
    expect(afterFirst.hitCount).toBe(1);
    expect(afterFirst.firstSeenAt).toBeTruthy();

    const replay = await request(sinkApp).get(`/api/v1/ssrf-callback/${rawToken}`).expect(410);
    expect(replay.body.error).toBe('CALLBACK_TOKEN_ALREADY_USED');
    const afterReplay = await prisma.ssrfCallbackToken.findUniqueOrThrow({ where: { id: cbId } });
    expect(afterReplay.hitCount).toBe(1);

    // Expired token returns 410 and never increments hitCount.
    const expiredToken = 'B'.repeat(40);
    const expiredId = randomUUID();
    await prisma.ssrfCallbackToken.create({
      data: {
        id: expiredId,
        organizationId: owner.orgId!,
        requestId: reqRecord.id,
        tokenHash: hashCallbackToken(expiredToken),
        expiresAt: new Date(Date.now() - 5_000),
      },
    });
    const expiredRes = await request(sinkApp).get(`/api/v1/ssrf-callback/${expiredToken}`).expect(410);
    expect(expiredRes.body.error).toBe('CALLBACK_TOKEN_EXPIRED');

    // Invalid / unknown tokens return 404.
    await request(sinkApp).get('/api/v1/ssrf-callback/short').expect(404);
    await request(sinkApp).get(`/api/v1/ssrf-callback/${'C'.repeat(40)}`).expect(404);
  });

  it('reports CONFIGURATION_MISSING when SSRF_CALLBACK_BASE_URL is unset and NOT_VERIFIED when no callback arrives', async () => {
    const admin = await signupWithOrg('SSRF Status Org');
    await enableMfa(admin);
    await prisma.user.update({ where: { id: admin.userId! }, data: { platformRole: 'SUPER_ADMIN' } });

    const site = await startLabSite((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><body><a href="/fetch?url=https://example.com">Fetch</a></body></html>');
    }, 8443);

    try {
      const reqRecord = await createApprovedScanRequest(admin, {
        websiteUrl: site.url,
        approvedModules: ['SSRF_CALLBACK_SAFE'],
      });

      // 1. Missing tunnel configuration -> CONFIGURATION_MISSING
      const run1 = await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/start-orchestration`, {}).expect(202);
      let stop = startDeepScanWorker();
      let status1: Array<{ module: string; status: string }> = [];
      try {
        const deadline = Date.now() + 12_000;
        while (Date.now() < deadline) {
          const r = await call(admin, 'get', `/api/v1/deep-scan-requests/${reqRecord.id}/runs`).expect(200);
          const m = r.body.items.find((x: { id: string }) => x.id === run1.body.run.id);
          if (m?.status === 'COMPLETED') {
            status1 = m.results.moduleStatuses;
            break;
          }
          await new Promise((res) => setTimeout(res, 100));
        }
      } finally {
        await stop();
      }
      expect(status1.find((m) => m.module === 'SSRF_CALLBACK_SAFE')?.status).toBe('CONFIGURATION_MISSING');

      // 2. Configured tunnel URL, target ignores callback param -> NOT_VERIFIED
      process.env.SSRF_CALLBACK_BASE_URL = 'https://quick-tunnel-demo.trycloudflare.com/api/v1/ssrf-callback';
      resetConfigForTests();
      const run2 = await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/start-orchestration`, {}).expect(202);
      stop = startDeepScanWorker();
      let status2: Array<{ module: string; status: string }> = [];
      try {
        const deadline = Date.now() + 12_000;
        while (Date.now() < deadline) {
          const r = await call(admin, 'get', `/api/v1/deep-scan-requests/${reqRecord.id}/runs`).expect(200);
          const m = r.body.items.find((x: { id: string }) => x.id === run2.body.run.id);
          if (m?.status === 'COMPLETED') {
            status2 = m.results.moduleStatuses;
            break;
          }
          await new Promise((res) => setTimeout(res, 100));
        }
      } finally {
        await stop();
      }
      expect(status2.find((m) => m.module === 'SSRF_CALLBACK_SAFE')?.status).toBe('NOT_VERIFIED');
    } finally {
      await site.close();
    }
  }, 25_000);

  it('confirms SSRF_CALLBACK_CONFIRMED when a controlled local callback receiver receives the probe token', async () => {
    const owner = await signupWithOrg('SSRF Confirmed Org');
    const sinkApp = createSsrfCallbackApp();
    let capturedToken = '';

    const site = await startLabSite(async (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1:8443');
      const supplied = u.searchParams.get('url');
      if (supplied) {
        const parts = supplied.split('/');
        capturedToken = parts[parts.length - 1] ?? '';
        // Deliver the token to our isolated local callback receiver app (simulating the tunnel forwarding).
        await request(sinkApp).get(`/api/v1/ssrf-callback/${capturedToken}`).expect(204);
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><body><a href="/proxy?url=https://example.com">Proxy</a></body></html>');
    }, 8443);

    try {
      const reqRecord = await createApprovedScanRequest(owner, {
        websiteUrl: site.url,
        approvedModules: ['SSRF_CALLBACK_SAFE'],
      });
      const result = await runSafeSsrfCallbackAssessment(
        site.url,
        ['127.0.0.1'],
        'https://local-tunnel.trycloudflare.com/api/v1/ssrf-callback',
        owner.orgId!,
        reqRecord.id,
      );
      expect(result.callbackReceived).toBe(true);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0]?.code).toBe('SSRF_CALLBACK_CONFIRMED');
      // Raw token must never be leaked in findings or tested evidence.
      expect(JSON.stringify(result)).not.toContain(capturedToken);
    } finally {
      await site.close();
    }
  });
});
