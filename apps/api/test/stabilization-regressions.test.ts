import { createHmac, randomUUID } from 'node:crypto';
import { prisma } from '@paymentproof/database';
import { sha256Hex } from '@paymentproof/security-utils';
import { describe, expect, it } from 'vitest';
import { verifyStripeWebhook, equalHex } from '../src/modules/payment-lab/provider-adapters';
import { call, createApprovedScanRequest, enableMfa, signupWithOrg } from './helpers';

describe('stabilization regressions', () => {
  it('runs PP-001..PP-012 in both SECURE and VULNERABLE_DEMO payment-lab modes without DB constraint crashes', async () => {
    const owner = await signupWithOrg('Payment Lab Regression');
    await enableMfa(owner);

    const secureRun = await call(owner, 'post', '/api/v1/payment-lab/run', { resetFixtures: true }).expect(200);
    expect(secureRun.body.run.mode).toBe('SECURE');
    expect(secureRun.body.run.summary.failed).toBe(0);
    expect(secureRun.body.run.summary.passed).toBe(12);

    await call(owner, 'patch', '/api/v1/payment-lab/mode', { mode: 'VULNERABLE_DEMO' }).expect(200);
    const vulnRun = await call(owner, 'post', '/api/v1/payment-lab/run', { resetFixtures: true }).expect(200);
    expect(vulnRun.body.run.mode).toBe('VULNERABLE_DEMO');
    expect(vulnRun.body.run.summary.total).toBe(12);
    expect(vulnRun.body.run.summary.failed).toBeGreaterThan(0);

    await call(owner, 'get', '/api/v1/payment-lab/orders/not-a-uuid').expect(404);
  });

  it('rejects Stripe webhook signatures containing non-hex or trailing garbage characters', () => {
    const payload = Buffer.from(JSON.stringify({ id: 'evt_1', type: 'checkout.session.completed' }));
    const timestamp = Math.floor(Date.now() / 1000);
    const validHex = createHmac('sha256', 'whsec_test_regression_secret')
      .update(`${timestamp}.`)
      .update(payload)
      .digest('hex');

    expect(equalHex(validHex, validHex)).toBe(true);
    expect(equalHex(validHex, `${validHex}ZZZZ`)).toBe(false);
    expect(equalHex(validHex, validHex.slice(0, -1))).toBe(false);
    expect(equalHex(validHex, 'not-hex')).toBe(false);
    expect(verifyStripeWebhook(payload, `t=${timestamp},v1=${validHex}ZZZZ`).valid).toBe(false);
  });

  it('validates UUID params, DB connector URLs, admin reject payloads, and SSRF callback PDF consistency', async () => {
    const owner = await signupWithOrg('Deep Scan Regression');
    await enableMfa(owner);
    await prisma.user.update({ where: { id: owner.userId! }, data: { platformRole: 'SUPER_ADMIN' } });

    await call(owner, 'get', '/api/v1/deep-scan-requests/not-a-uuid/runs').expect(404);
    await call(owner, 'get', '/api/v1/deep-scan-requests/runs/not-a-uuid/report.pdf').expect(404);
    await call(owner, 'get', '/api/v1/deep-scan-requests/reports/not-a-uuid.pdf').expect(404);

    const pending = await createApprovedScanRequest(owner, {
      websiteUrl: 'https://regression.example.test',
      status: 'PENDING_REVIEW',
    });
    const badReject = await call(owner, 'post', `/api/v1/deep-scan-requests/admin/${pending.id}/reject`, {
      reviewNotes: 'no',
    }).expect(400);
    expect(badReject.body.error.code).toBe('VALIDATION_FAILED');

    const approved = await createApprovedScanRequest(owner, {
      websiteUrl: 'https://db-meta.example.test',
      approvedModules: ['DATABASE_METADATA', 'SSRF_CALLBACK_SAFE'],
    });
    const badDbUrl = await call(owner, 'post', `/api/v1/deep-scan-requests/${approved.id}/database-metadata-config`, {
      connectionString: 'postgresql://[invalid-url-format-for-test',
    }).expect(422);
    expect(badDbUrl.body.error.code).toBe('INVALID_DATABASE_URL');

    const callbackId = randomUUID();
    const token = 'A'.repeat(40);
    await prisma.ssrfCallbackToken.create({
      data: {
        id: callbackId,
        organizationId: owner.orgId!,
        requestId: approved.id,
        tokenHash: sha256Hex(token),
        hitCount: 2,
        firstSeenAt: new Date(),
        lastSeenAt: new Date(),
        expiresAt: new Date(Date.now() + 86400_000),
      },
    });
    const runId = randomUUID();
    await prisma.$executeRawUnsafe(
      'INSERT INTO "DeepScanRun" ("id","requestId","organizationId","status","results","startedAt","completedAt") VALUES ($1::uuid,$2::uuid,$3::uuid,\'COMPLETED\',$4::jsonb,NOW(),NOW())',
      runId,
      approved.id,
      owner.orgId!,
      JSON.stringify({
        module: 'deep_security_assessment',
        summary: 'SSRF callback probe sent',
        scopeNote: 'Approved scope only.',
        testedParameters: 1,
        requestsSent: 2,
        tested: [],
        callbackIds: [callbackId],
        findings: [],
      }),
    );

    const createdReport = await call(owner, 'post', `/api/v1/deep-scan-requests/runs/${runId}/reports`, {}).expect(201);
    const saved = await prisma.deepScanReport.findUniqueOrThrow({ where: { id: createdReport.body.report.id } });
    const snapshot = saved.snapshot as { findings: Array<{ code: string }> };
    expect(snapshot.findings.filter((f) => f.code === 'SSRF_CALLBACK_CONFIRMED')).toHaveLength(1);

    const pdfRes = await call(owner, 'get', `/api/v1/deep-scan-requests/runs/${runId}/report.pdf`).expect(200);
    expect(pdfRes.headers['content-type']).toContain('application/pdf');
    expect(Buffer.isBuffer(pdfRes.body) ? pdfRes.body.toString('utf8') : String(pdfRes.text ?? '')).toContain('%PDF-');

    const directApproved = await call(owner, 'post', '/api/v1/deep-scan-requests/admin', {
      organizationId: owner.orgId,
      companyName: 'Direct Approve Co',
      contactName: 'Owner Person',
      contactEmail: 'owner@direct-approve.example',
      websiteUrl: 'https://direct-approve.example',
      approveImmediately: true,
    }).expect(201);
    expect(directApproved.body.request.status).toBe('APPROVED');
    expect(directApproved.body.request.approvedModules).toContain('PASSIVE_WEBSITE_SCAN');
  });
});
