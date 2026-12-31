import { prisma } from '@paymentproof/database';
import { describe, expect, it } from 'vitest';
import { call, createLegacyTestApp, enableMfa, inDays, signupWithOrg as baseSignupWithOrg, startLabSite, targetInput, type Client } from './helpers';
import { runAssessment } from '../src/modules/assessments/engine';

const legacyApp = createLegacyTestApp();
const signupWithOrg = (orgName?: string) => baseSignupWithOrg(orgName, legacyApp);

/**
 * End-to-end coverage of the deep-testing execution engine (engine.ts): a
 * verified, DEEP-approved LOCAL_LAB target runs a full assessment covering
 * the passive modules, the active-indicator checks, and the PP-001…012
 * payment/webhook/fulfilment tests against the built-in mock merchant lab —
 * proving the whole Mode B pipeline this session added actually executes,
 * not just that it queues jobs (ScanJob execution was previously a stub).
 */

const APPROVAL = { authorizerName: 'Jordan Owner', authorizerTitle: 'CTO', attestationText: 'I confirm I own this website and authorize PaymentProof testing within the stated scope.' };
const LAB_PORT = 8081; // distinct from public-scan.test.ts's LAB_PORT to avoid any cross-file port collision

async function waitForAssessment(c: Client, id: string, status: string, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const res = await call(c, 'get', `/api/v1/assessments/${id}`).expect(200);
    if (res.body.assessment.status === status) return res.body.assessment;
    if (Date.now() > deadline) throw new Error(`Timed out waiting for assessment ${id} to reach ${status}; last status was ${res.body.assessment.status}`);
    await new Promise((r) => setTimeout(r, 100));
  }
}

async function labTarget(c: Client, html: string) {
  const site = await startLabSite(
    (req, res) => {
      if (req.url === '/.well-known/paymentproof-verification.txt') return res.writeHead(200, { 'content-type': 'text/plain' }).end(site.expectedValue);
      if (req.url === '/.env') return res.writeHead(200).end('DB_PASSWORD=hunter2\n');
      res.writeHead(200, { 'content-type': 'text/html', 'set-cookie': ['sid=abc; HttpOnly'] });
      res.end(html);
    },
    LAB_PORT,
  ) as Awaited<ReturnType<typeof startLabSite>> & { expectedValue: string };

  const created = await call(c, 'post', '/api/v1/targets', targetInput({ url: site.url, environment: 'LOCAL_LAB' })).expect(201);
  const id = created.body.target.id as string;
  const start = await call(c, 'post', `/api/v1/targets/${id}/verify`, { method: 'HTTP_FILE' }).expect(201);
  site.expectedValue = start.body.verification.instructions.expectedValue;
  const ok = await call(c, 'post', `/api/v1/targets/${id}/verify/check`).expect(200);
  expect(ok.body.verified).toBe(true);
  await enableMfa(c);
  await call(c, 'post', `/api/v1/targets/${id}/approve`, { ...APPROVAL, level: 'DEEP', validUntil: inDays(60) }).expect(200);
  return { targetId: id, site };
}

describe('deep-assessment execution engine', () => {
  it('runs passive, active-indicator and payment-logic jobs against an authorized LOCAL_LAB target', async () => {
    const c = await signupWithOrg();
    const html = '<html><head></head><body><form method="post"><input name="x"></form><script src="/vendor/jquery-1.9.1.min.js"></script></body></html>';
    const { targetId, site } = await labTarget(c, html);
    try {
      await call(c, 'patch', `/api/v1/targets/${targetId}/lab-merchant`, { insecureMode: true }).expect(200);
      const created = await call(c, 'post', '/api/v1/assessments', {
        targetId,
        name: 'Full deep review',
        mode: 'DEEP',
        allowedMethods: ['PASSIVE_HTTP', 'SECURITY_HEADERS', 'SCRIPT_INVENTORY', 'API_SECURITY_ACTIVE', 'PAYMENT_LOGIC', 'WEBHOOK_VALIDATION', 'FULFILMENT_AUTHORIZATION'],
        includeScope: [new URL(site.url).hostname],
        startsAt: new Date().toISOString(),
        expiresAt: inDays(7),
        rateLimitPerMinute: 30,
      }).expect(201);
      const a = created.body.assessment;
      await call(c, 'post', `/api/v1/assessments/${a.id}/approve`, { attestationText: 'Scope and window reviewed for this deep assessment.' }).expect(200);
      await call(c, 'post', `/api/v1/assessments/${a.id}/start`).expect(200);
      await runAssessment(a.id);

      const finished = await waitForAssessment(c, a.id, 'COMPLETED');
      const jobs = finished.scanJobs as Array<{ method: string; status: string }>;
      expect(jobs.every((j) => j.status === 'SUCCEEDED')).toBe(true);

      // Passive modules produced findings (missing security headers, outdated jquery).
      const findings = await prisma.finding.findMany({ where: { assessmentId: a.id } });
      expect(findings.some((f) => f.title.includes('Strict-Transport-Security'))).toBe(true);
      expect(findings.some((f) => f.title.toLowerCase().includes('outdated'))).toBe(true);
      // The exposed /.env indicator fired.
      expect(findings.some((f) => f.title.includes('Sensitive file'))).toBe(true);

      // PP-001…012 ran against the mock lab (insecureMode defaults true), demonstrating the vulnerability class.
      const ppTests = await prisma.paymentTest.findMany({ where: { assessmentId: a.id }, orderBy: { testCode: 'asc' } });
      const codes = ppTests.map((t) => t.testCode);
      expect(codes).toEqual(['PP-001', 'PP-002', 'PP-003', 'PP-004', 'PP-005', 'PP-006', 'PP-007', 'PP-008', 'PP-009', 'PP-010', 'PP-011', 'PP-012']);
      expect(ppTests.filter((t) => t.status === 'FAILED').length).toBeGreaterThan(0);
      expect(ppTests.find((t) => t.testCode === 'PP-001')?.status).toBe('FAILED'); // insecureMode: frontend-only signal marks the order paid

      // A matching, catalogue-linked Finding exists for every FAILED PP test.
      const ppFindings = await prisma.finding.findMany({ where: { assessmentId: a.id, vulnerabilityId: { not: null } } });
      expect(ppFindings.length).toBe(ppTests.filter((t) => t.status === 'FAILED').length);
    } finally {
      await site.close();
    }
  }, 25_000);

  it('demonstrates the fixed/secure path when insecureMode is false (the default)', async () => {
    const c = await signupWithOrg();
    const { targetId, site } = await labTarget(c, '<html><body>ok</body></html>');
    try {
      const merchantRes = await call(c, 'get', `/api/v1/targets/${targetId}/lab-merchant`).expect(200);
      expect(merchantRes.body.labMerchant.insecureMode).toBe(false);
      await call(c, 'patch', `/api/v1/targets/${targetId}/lab-merchant`, { insecureMode: false }).expect(200);

      const created = await call(c, 'post', '/api/v1/assessments', {
        targetId, name: 'Fixed-build retest', mode: 'DEEP', allowedMethods: ['PAYMENT_LOGIC'],
        includeScope: [new URL(site.url).hostname], startsAt: new Date().toISOString(), expiresAt: inDays(7), rateLimitPerMinute: 30,
      }).expect(201);
      const a = created.body.assessment;
      await call(c, 'post', `/api/v1/assessments/${a.id}/approve`, { attestationText: 'Retest after remediation.' }).expect(200);
      await call(c, 'post', `/api/v1/assessments/${a.id}/start`).expect(200);
      await runAssessment(a.id);
      await waitForAssessment(c, a.id, 'COMPLETED');

      const ppTests = await prisma.paymentTest.findMany({ where: { assessmentId: a.id } });
      expect(ppTests.find((t) => t.testCode === 'PP-001')?.status).toBe('PASSED');
      expect(ppTests.filter((t) => t.status === 'FAILED').length).toBe(0);
    } finally {
      await site.close();
    }
  }, 25_000);

  it('skips payment-logic tests entirely for a target that is not LOCAL_LAB', async () => {
    const c = await signupWithOrg();
    // A DEEP-approved PRODUCTION-style target with no mock merchant lab behind it.
    const site = await startLabSite((_req, res) => res.writeHead(200, { 'content-type': 'text/html' }).end('<html></html>'), 8082);
    try {
      const created = await call(c, 'post', '/api/v1/targets', targetInput({ url: site.url, environment: 'LOCAL_LAB' })).expect(201);
      const id = created.body.target.id as string;
      const start = await call(c, 'post', `/api/v1/targets/${id}/verify`, { method: 'HTTP_FILE' }).expect(201);
      const expectedValue = start.body.verification.instructions.expectedValue as string;
      // Re-point the server to answer the well-known file after we know the token, then verify.
      await site.close();
      const site2 = await startLabSite((req, res) => {
        if (req.url === '/.well-known/paymentproof-verification.txt') return res.writeHead(200, { 'content-type': 'text/plain' }).end(expectedValue);
        res.writeHead(200, { 'content-type': 'text/html' }).end('<html></html>');
      }, 8082);
      try {
        const ok = await call(c, 'post', `/api/v1/targets/${id}/verify/check`).expect(200);
        expect(ok.body.verified).toBe(true);
        // Force the target to a non-lab environment the way a real staging/production target would be.
        await prisma.target.update({ where: { id }, data: { environment: 'STAGING' } });
        await enableMfa(c);
        await call(c, 'post', `/api/v1/targets/${id}/approve`, { ...APPROVAL, level: 'DEEP', validUntil: inDays(60) }).expect(200);

        const createdA = await call(c, 'post', '/api/v1/assessments', {
          targetId: id, name: 'No-lab payment check', mode: 'DEEP', allowedMethods: ['PAYMENT_LOGIC'],
          includeScope: [new URL(site2.url).hostname], startsAt: new Date().toISOString(), expiresAt: inDays(7), rateLimitPerMinute: 30,
        }).expect(201);
        const a = createdA.body.assessment;
        await call(c, 'post', `/api/v1/assessments/${a.id}/approve`, { attestationText: 'Scope and window reviewed and approved.' }).expect(200);
        await call(c, 'post', `/api/v1/assessments/${a.id}/start`).expect(200);
      await runAssessment(a.id);
        await waitForAssessment(c, a.id, 'COMPLETED');

        const ppTests = await prisma.paymentTest.findMany({ where: { assessmentId: a.id } });
        expect(ppTests.every((t) => t.status === 'SKIPPED')).toBe(true);
        expect(ppTests.length).toBe(7); // PAYMENT_LOGIC's own 7 codes
      } finally {
        await site2.close();
      }
    } finally {
      // site is already closed above in the normal path; guard against double-close.
      await site.close().catch(() => undefined);
    }
  }, 25_000);
});
