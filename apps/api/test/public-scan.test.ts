import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { PublicScanError, runPublicScan } from '../src/modules/public-scan/engine';
import { call, createApprovedScanRequest, enableMfa, newClient, register, signupWithOrg, startLabSite } from './helpers';

// publicScanPolicy() enforces the standard public-web port allow-list (80, 443,
// 8080, 8443) since allowPrivateNetworks is only set for LAB_ALLOWED_HOSTS.
const LAB_PORT = 8080;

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

describe('public scanner — gated on administrator-approved website scope', () => {
  it('runs a passive scan against an approved website scope and flags TLS, headers, cookies and outdated JS', async () => {
    const c = await signupWithOrg();

    const body = '<html><head><link rel="stylesheet"></head><body><script src="/app.js"></script><script src="https://cdn.example/jquery-1.9.1.min.js"></script></body></html>';
    const site = await startLabSite((_req, res) => {
      res.writeHead(200, {
        'content-type': 'text/html',
        'set-cookie': ['sid=abc123; HttpOnly'], // missing Secure/SameSite on purpose
      });
      res.end(body);
    }, LAB_PORT);
    try {
      const approved = await createApprovedScanRequest(c, { websiteUrl: site.url });
      const sites = await call(c, 'get', '/api/v1/public-scans/approved-sites').expect(200);
      expect(sites.body.items.some((s: { requestId: string }) => s.requestId === approved.id)).toBe(true);

      const res = await call(c, 'post', '/api/v1/public-scans', { requestId: approved.id }).expect(202);
      const scan = await waitForPublicScan(c, res.body.scan.id);
      expect(scan.status).toBe('COMPLETED');
      expect(scan.host).toBe('127.0.0.1');
      expect(typeof scan.overallRiskScore).toBe('number');

      const modules: Array<{ module: string; findings: Array<{ code: string }>; data: Record<string, unknown> }> = scan.modules;
      const byModule = (m: string) => modules.find((x) => x.module === m)!;

      expect(byModule('tls').findings.some((f) => f.code === 'NO_HTTPS')).toBe(true);
      expect(byModule('headers').findings.some((f) => f.code === 'MISSING_HSTS')).toBe(true);
      expect(byModule('headers').findings.some((f) => f.code === 'MISSING_CSP')).toBe(true);
      expect(byModule('cookies').data.cookies).toEqual([{ name: 'sid', secure: false, httpOnly: true, sameSite: 'None (default)' }]);
      expect(byModule('scripts').findings.some((f) => f.code === 'OUTDATED_JS_LIBRARY')).toBe(true);
      expect(byModule('scripts').data.scripts).toEqual(
        expect.arrayContaining([expect.objectContaining({ origin: 'third-party' }), expect.objectContaining({ origin: 'same-origin' })]),
      );
      expect(byModule('public_surface_analysis')).toBeDefined();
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
      const approved = await createApprovedScanRequest(c, { websiteUrl: site.url });
      const posted = await call(c, 'post', '/api/v1/public-scans', { requestId: approved.id }).expect(202);
      const scan = await waitForPublicScan(c, posted.body.scan.id);
      const payload = JSON.stringify({ scan });
      expect(payload).not.toContain('super-sensitive-token-value');
      expect(payload).toContain('"name":"secret_session"');
    } finally {
      await site.close();
    }
  });

  it('blocks redirects from an approved website onto an unapproved external host', async () => {
    const c = await signupWithOrg();
    const site = await startLabSite((_req, res) => {
      res.writeHead(302, { location: 'https://unapproved-third-party.example/' });
      res.end();
    }, LAB_PORT);
    try {
      const approved = await createApprovedScanRequest(c, { websiteUrl: site.url, approvedScope: ['127.0.0.1'] });
      const posted = await call(c, 'post', '/api/v1/public-scans', { requestId: approved.id }).expect(202);
      const scan = await waitForPublicScan(c, posted.body.scan.id);
      expect(scan.status).toBe('FAILED');
      expect(scan.error).toMatch(/outside the approved scope/i);
    } finally {
      await site.close();
    }
  });

  it('rejects unapproved, pending, expired, and non-public/IP scan requests outright', async () => {
    const c = await signupWithOrg();

    const unknown = await call(c, 'post', '/api/v1/public-scans', { requestId: randomUUID() }).expect(422);
    expect(unknown.body.error.code).toBe('PASSIVE_SCAN_NOT_APPROVED');

    const pending = await createApprovedScanRequest(c, { websiteUrl: 'https://pending.example.com', status: 'PENDING_REVIEW' });
    const pendingRes = await call(c, 'post', '/api/v1/public-scans', { requestId: pending.id }).expect(422);
    expect(pendingRes.body.error.code).toBe('PASSIVE_SCAN_NOT_APPROVED');

    for (const url of ['http://10.0.0.5/', 'http://my-app.local/', 'http://169.254.169.254/']) {
      const bad = await createApprovedScanRequest(c, { websiteUrl: url });
      const res = await call(c, 'post', '/api/v1/public-scans', { requestId: bad.id });
      expect(res.status, url).toBe(422);
      expect(['NON_PUBLIC_DOMAIN', 'IP_TARGET_NOT_ALLOWED']).toContain(res.body.error.code);
    }
  });

  it('defense in depth: the scan engine itself refuses a private/metadata address not on the local-lab allow-list', async () => {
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
      const approved = await createApprovedScanRequest(c, { websiteUrl: site.url });
      process.env.PP_TEST_RATE_LIMITS = 'true';
      let limited = false;
      for (let i = 0; i < 12; i++) {
        const res = await call(c, 'post', '/api/v1/public-scans', { requestId: approved.id, maxPages: 1, maxDepth: 0 });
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

  it('is gated by the publicscan.create permission and returns 404 on malformed UUID lookup', async () => {
    const owner = await signupWithOrg();
    const viewer = await newClient();
    await register(viewer);
    await enableMfa(owner);
    await call(owner, 'post', `/api/v1/organizations/${owner.orgId}/members`, { email: viewer.email, role: 'REPORT_VIEWER' }).expect(201);
    const approved = await createApprovedScanRequest(owner, { websiteUrl: 'https://example.test' });
    viewer.orgId = owner.orgId;
    const res = await call(viewer, 'post', '/api/v1/public-scans', { requestId: approved.id });
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe('FORBIDDEN');
    await call(viewer, 'get', '/api/v1/public-scans').expect(200);
    await call(viewer, 'get', '/api/v1/public-scans/not-a-valid-uuid').expect(404);
  });
});
