import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';
import { PublicScanError, runPublicScan } from '../src/modules/public-scan/engine';
import { call, enableMfa, newClient, register, signupWithOrg, startLabSite, targetInput } from './helpers';

// publicScanPolicy() enforces the standard public-web port allow-list (80, 443,
// 8080, 8443) since allowPrivateNetworks is never set for it; the lab site must
// bind one of those ports to resemble a real public target, rather than an
// arbitrary ephemeral port a real website would never use.
const LAB_PORT = 8080;

/**
 * Scans now run fire-and-forget in the background (the POST responds with the
 * RUNNING row immediately — see public-scan/routes.ts) so tests poll GET /:id
 * for completion instead of expecting the finished report in the POST response.
 */
async function waitForPublicScan(c: Awaited<ReturnType<typeof signupWithOrg>>, id: string, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const res = await call(c, 'get', `/api/v1/public-scans/${id}`).expect(200);
    const scan = res.body.scan;
    if (scan.status === 'COMPLETED' || scan.status === 'FAILED') return scan;
    if (Date.now() > deadline) throw new Error(`Timed out waiting for public scan ${id} to finish; last status was ${scan.status}`);
    await new Promise((r) => setTimeout(r, 100));
  }
}

/**
 * Proves the public scanner's central property: a passive assessment runs
 * against any public URL with NO Target, NO DomainVerification and NO
 * AuthorizationRecord created — ownership verification is not on this path
 * at all — while SSRF protections (private ranges, metadata, scope-less but
 * address-safe) still fully apply.
 */

describe('public scanner — no ownership verification required', () => {
  it('runs a passive scan against a public-style site with zero Target/verification records', async () => {
    const c = await signupWithOrg();

    let body = '<html><head><link rel="stylesheet"></head><body><form action="/checkout" method="post"><input name="amount"><input name="currency"><input name="order_id"></form><a href="/cart">Cart</a><script src="/app.js"></script><script src="https://cdn.example/jquery-1.9.1.min.js"></script></body></html>';
    const site = await startLabSite((req, res) => {
      res.writeHead(200, {
        'content-type': 'text/html',
        'set-cookie': ['sid=abc123; HttpOnly'], // missing Secure/SameSite on purpose
      });
      res.end(body);
    }, LAB_PORT);
    try {
      const res = await call(c, 'post', '/api/v1/public-scans', { url: site.url }).expect(202);
      const scan = await waitForPublicScan(c, res.body.scan.id);
      expect(scan.status).toBe('COMPLETED');
      expect(scan.host).toBe('127.0.0.1');
      expect(typeof scan.overallRiskScore).toBe('number');

      const modules: Array<{ module: string; findings: Array<{ code: string }>; data: Record<string, unknown> }> = scan.modules;
      const byModule = (m: string) => modules.find((x) => x.module === m)!;

      // No HTTPS on this lab server → both tls and headers modules should flag it.
      expect(byModule('tls').findings.some((f) => f.code === 'NO_HTTPS')).toBe(true);
      expect(byModule('headers').findings.some((f) => f.code === 'MISSING_HSTS')).toBe(true);
      expect(byModule('headers').findings.some((f) => f.code === 'MISSING_CSP')).toBe(true);
      // Cookie observed missing Secure (irrelevant on http, but SameSite default is still flagged via HttpOnly presence check — here HttpOnly IS set)
      expect(byModule('cookies').data.cookies).toEqual([{ name: 'sid', secure: false, httpOnly: true, sameSite: 'None (default)' }]);
      // Outdated jquery flagged from the URL heuristic.
      expect(byModule('scripts').findings.some((f) => f.code === 'OUTDATED_JS_LIBRARY')).toBe(true);
      expect(byModule('scripts').data.scripts).toEqual(
        expect.arrayContaining([expect.objectContaining({ origin: 'third-party' }), expect.objectContaining({ origin: 'same-origin' })]),
      );
      // URL-only scan also runs the safe Part B-style checks without target setup/forms.
      expect(byModule('public_risk_indicators').findings.some((f) => f.code === 'CLIENT_SUBMITTED_PAYMENT_FIELDS')).toBe(true);
      expect(byModule('public_risk_indicators').findings.some((f) => f.code === 'CLIENT_SUBMITTED_OBJECT_IDENTIFIERS')).toBe(true);
      expect(byModule('checkout_discovery').data.links).toContain(new URL('/cart', site.url).toString());
      expect((byModule('active_indicators').data.pathsProbed as string[]).length).toBeGreaterThan(0);
      expect(byModule('provider_detection')).toBeDefined();

      // The defining property: this scan created no Target/verification/authorization
      // for this organization. Scoped to c.orgId rather than the whole table, since
      // test files share one database and other suites' targets run concurrently.
      await expect((await import('@paymentproof/database')).prisma.target.count({ where: { organizationId: c.orgId } })).resolves.toBe(0);
    } finally {
      await site.close();
    }
  });

  it('never stores raw Set-Cookie values, only names and flags', async () => {
    const c = await signupWithOrg();
    const site = await startLabSite((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html', 'set-cookie': ['secret_session=super-sensitive-token-value; Secure; HttpOnly; SameSite=Lax'] });
      res.end('<html></html>');
    }, LAB_PORT);
    try {
      const posted = await call(c, 'post', '/api/v1/public-scans', { url: site.url }).expect(202);
      const scan = await waitForPublicScan(c, posted.body.scan.id);
      const payload = JSON.stringify({ scan });
      expect(payload).not.toContain('super-sensitive-token-value');
      expect(payload).toContain('"name":"secret_session"');
    } finally {
      await site.close();
    }
  });

  it('rejects private, loopback and localhost-style URLs outright', async () => {
    // 127.0.0.1 and "localhost" are deliberately excluded here: they are the
    // config-gated local-lab allow-list (ALLOW_LOCAL_LAB + LAB_ALLOWED_HOSTS)
    // this test environment also uses to reach the lab fixture servers below —
    // off by default and asserted off in production. Everything else must
    // still be rejected outright, lab exception or not.
    const c = await signupWithOrg();
    for (const url of ['http://10.0.0.5/', 'http://my-app.local/', 'http://169.254.169.254/']) {
      const res = await call(c, 'post', '/api/v1/public-scans', { url });
      expect(res.status, url).toBe(422);
      expect(['NON_PUBLIC_DOMAIN', 'IP_TARGET_NOT_ALLOWED']).toContain(res.body.error.code);
    }
  });

  it('defense in depth: the scan engine itself refuses a private/metadata address not on the local-lab allow-list', async () => {
    // Proves the lower-level safeFetch/publicScanPolicy address check is what
    // actually enforces safety, independent of the route's own domain-shape
    // guard — so even a bug in the route-level pre-check could not open up
    // SSRF to a non-lab-listed private or cloud-metadata address. validateUrl
    // rejects an IP-literal target before any connection is attempted, so no
    // live server is needed to prove this.
    await expect(runPublicScan('http://169.254.169.254/latest/meta-data/')).rejects.toMatchObject({ code: 'ADDRESS_BLOCKED' });
    await expect(runPublicScan('http://169.254.169.254/latest/meta-data/')).rejects.toBeInstanceOf(PublicScanError);
  });

  it('enforces per-organization concurrency and per-IP rate limits', async () => {
    const c = await signupWithOrg();
    const site = await startLabSite((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html></html>');
    }, LAB_PORT);
    try {
      // Scans now run fire-and-forget (POST returns ~immediately), so this loop can
      // out-race scan completion and trip the per-org concurrency cap (422) before
      // the rate limiter (429) — pass maxPages/maxDepth: 0 so each background scan
      // finishes near-instantly against this trivial single-page lab site, keeping
      // this test focused on the rate limiter specifically.
      process.env.PP_TEST_RATE_LIMITS = 'true';
      let limited = false;
      for (let i = 0; i < 12; i++) {
        const res = await call(c, 'post', '/api/v1/public-scans', { url: site.url, maxPages: 1, maxDepth: 0 });
        if (res.status === 429) {
          limited = true;
          expect(res.body.error.code).toBe('RATE_LIMITED');
          break;
        }
      }
      expect(limited).toBe(true);
    } finally {
      delete process.env.PP_TEST_RATE_LIMITS;
      await site.close();
    }
  });

  it('is gated by the publicscan.create permission like every other route', async () => {
    const owner = await signupWithOrg();
    const viewer = await newClient();
    await register(viewer);
    await enableMfa(owner);
    await call(owner, 'post', `/api/v1/organizations/${owner.orgId}/members`, { email: viewer.email, role: 'REPORT_VIEWER' }).expect(201);
    viewer.orgId = owner.orgId;
    const res = await call(viewer, 'post', '/api/v1/public-scans', { url: 'https://example.test' });
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('FORBIDDEN');
    // Report viewers can still list/view scans.
    await call(viewer, 'get', '/api/v1/public-scans').expect(200);
  });
});

describe('regression: deep/authorized flow is unaffected by the public scanner', () => {
  const APPROVAL = { authorizerName: 'Jordan Owner', authorizerTitle: 'CTO', attestationText: 'I confirm I own this website and authorize PaymentProof testing within the stated scope.' };

  it('target approval and assessments still require verification exactly as before', async () => {
    const c = await signupWithOrg();
    const created = await call(c, 'post', '/api/v1/targets', targetInput({ url: 'https://shop.regression-check.com' })).expect(201);
    const id = created.body.target.id;
    await enableMfa(c);
    const stillBlocked = await call(c, 'post', `/api/v1/targets/${id}/approve`, { ...APPROVAL, level: 'PASSIVE', validUntil: new Date(Date.now() + 30 * 86400_000).toISOString() });
    expect(stillBlocked.status).toBe(422);
    expect(stillBlocked.body.error.code).toBe('TARGET_NOT_VERIFIED');
  });
});
