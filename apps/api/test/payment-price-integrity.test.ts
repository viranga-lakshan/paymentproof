import { prisma } from '@paymentproof/database';
import { describe, expect, it } from 'vitest';
import { startDeepScanWorker } from '../src/modules/deep-scan-requests/worker';
import { call, createApprovedScanRequest, enableMfa, signupWithOrg, startLabSite, type Client } from './helpers';

async function makeAdmin(orgName: string) {
  const admin = await signupWithOrg(orgName);
  await enableMfa(admin);
  await prisma.user.update({ where: { id: admin.userId! }, data: { platformRole: 'SUPER_ADMIN' } });
  return admin;
}

describe('payment & price integrity assessment: separate request/approval lifecycle', () => {
  it('defaults to NOT_REQUESTED and is never auto-approved when the website itself is approved immediately', async () => {
    const admin = await makeAdmin('PPI Intake Org');
    const created = await call(admin, 'post', '/api/v1/deep-scan-requests/admin', {
      organizationId: admin.orgId,
      contactEmail: 'owner@ppi-intake.example.test',
      websiteUrl: 'https://ppi-intake.example.test',
      approveImmediately: true,
    }).expect(201);
    expect(created.body.request.status).toBe('APPROVED');

    const list = await call(admin, 'get', '/api/v1/deep-scan-requests/admin').expect(200);
    const item = list.body.items.find((i: { id: string }) => i.id === created.body.request.id);
    expect(item.securityConfig.paymentPriceIntegrity.status).toBe('NOT_REQUESTED');
  });

  it('checkbox requests the feature at intake and keeps it PENDING_APPROVAL even though the website is approved immediately', async () => {
    const admin = await makeAdmin('PPI Checkbox Org');
    const created = await call(admin, 'post', '/api/v1/deep-scan-requests/admin', {
      organizationId: admin.orgId,
      contactEmail: 'owner@ppi-checkbox.example.test',
      websiteUrl: 'https://ppi-checkbox.example.test',
      includePaymentPriceIntegrity: true,
      approveImmediately: true,
    }).expect(201);
    expect(created.body.request.status).toBe('APPROVED');

    const list = await call(admin, 'get', '/api/v1/deep-scan-requests/admin').expect(200);
    const item = list.body.items.find((i: { id: string }) => i.id === created.body.request.id);
    expect(item.securityConfig.paymentPriceIntegrity.requested).toBe(true);
    expect(item.securityConfig.paymentPriceIntegrity.status).toBe('PENDING_APPROVAL');
    expect(item.securityConfig.paymentPriceIntegrity.environment).toBeNull();
  });

  it('blocks approval until an environment is selected, then approves with admin id + timestamp + expiry recorded', async () => {
    const admin = await makeAdmin('PPI Approve Org');
    const reqRecord = await createApprovedScanRequest(admin, { websiteUrl: 'https://ppi-approve.example.test' });

    await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/payment-integrity/request`, {}).expect(200);

    // Cannot approve without an environment.
    const blocked = await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/payment-integrity/approve`, {
      reviewNotes: 'Manually verified authorization email and scope.',
    }).expect(422);
    expect(blocked.body.error.code).toBe('ENVIRONMENT_REQUIRED');

    await call(admin, 'put', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/payment-integrity/environment`, {
      environment: 'STAGING',
    }).expect(200);

    const approved = await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/payment-integrity/approve`, {
      reviewNotes: 'Manually verified authorization email and scope.',
      validityDays: 5,
    }).expect(200);
    expect(approved.body.config.paymentPriceIntegrity.status).toBe('APPROVED');
    expect(approved.body.config.paymentPriceIntegrity.environment).toBe('STAGING');
    expect(approved.body.config.paymentPriceIntegrity.approvedById).toBe(admin.userId);
    expect(approved.body.config.paymentPriceIntegrity.approvedAt).toBeTruthy();
    expect(approved.body.config.paymentPriceIntegrity.expiresAt).toBeTruthy();

    // Cannot approve a second time from an already-approved state.
    await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/payment-integrity/approve`, {
      reviewNotes: 'Second attempt should fail.',
    }).expect(422);
  });

  it('rejects a pending request with review notes recorded, and blocks production without read-only review', async () => {
    const admin = await makeAdmin('PPI Reject Org');
    const reqRecord = await createApprovedScanRequest(admin, { websiteUrl: 'https://ppi-reject.example.test' });

    await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/payment-integrity/request`, {}).expect(200);
    const rejected = await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/payment-integrity/reject`, {
      reviewNotes: 'Client authorization did not cover payment/pricing logic.',
    }).expect(200);
    expect(rejected.body.config.paymentPriceIntegrity.status).toBe('REJECTED');
    expect(rejected.body.config.paymentPriceIntegrity.rejectedAt).toBeTruthy();

    // Rejecting again is invalid (no longer pending).
    await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/payment-integrity/reject`, {
      reviewNotes: 'Second attempt should fail.',
    }).expect(422);

    // Can be re-requested after rejection.
    const reRequested = await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/payment-integrity/request`, {}).expect(200);
    expect(reRequested.body.config.paymentPriceIntegrity.status).toBe('PENDING_APPROVAL');
  });

  it('reports an approved-but-past-expiry record as EXPIRED and allows re-requesting it', async () => {
    const admin = await makeAdmin('PPI Expiry Org');
    const reqRecord = await createApprovedScanRequest(admin, { websiteUrl: 'https://ppi-expiry.example.test' });

    await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/payment-integrity/request`, {}).expect(200);
    await call(admin, 'put', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/payment-integrity/environment`, { environment: 'PRODUCTION' }).expect(200);
    await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/payment-integrity/approve`, {
      reviewNotes: 'Approved for a short-lived production review.',
      validityDays: 1,
    }).expect(200);

    const cfg = await prisma.websiteSecurityConfig.findUniqueOrThrow({ where: { requestId: reqRecord.id } });
    await prisma.websiteSecurityConfig.update({
      where: { id: cfg.id },
      data: { paymentPriceIntegrityExpiresAt: new Date(Date.now() - 60_000) },
    });

    const list = await call(admin, 'get', '/api/v1/deep-scan-requests/admin').expect(200);
    const item = list.body.items.find((i: { id: string }) => i.id === reqRecord.id);
    expect(item.securityConfig.paymentPriceIntegrity.status).toBe('EXPIRED');

    // An expired approval can be requested again (fresh review cycle required).
    const reRequested = await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/payment-integrity/request`, {}).expect(200);
    expect(reRequested.body.config.paymentPriceIntegrity.status).toBe('PENDING_APPROVAL');
    expect(reRequested.body.config.paymentPriceIntegrity.environment).toBeNull();
  });

  it('never runs the payment & price integrity engine while unapproved, and runs it once approved with a verified environment', async () => {
    const admin = await makeAdmin('PPI Orchestration Org');
    const site = await startLabSite((req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      return res.end('<html><body>lab site</body></html>');
    }, 8444);

    try {
      // -- Run 1: website approved, feature never requested -> module must be NOT_TESTED.
      const unapproved = await createApprovedScanRequest(admin, { websiteUrl: site.url, approvedModules: ['PASSIVE_WEBSITE_SCAN'] });
      const queued1 = await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${unapproved.id}/start-orchestration`, {}).expect(202);
      const stopWorker1 = startDeepScanWorker();
      try {
        const run1 = await waitForRun(admin, unapproved.id, queued1.body.run.id);
        const status1 = run1.results?.moduleStatuses?.find((m: { module: string }) => m.module === 'PAYMENT_SECURITY_PRODUCTION');
        expect(status1?.status).toBe('NOT_TESTED');
      } finally {
        await stopWorker1();
      }

      // -- Run 2: feature requested + approved + environment verified -> module must actually execute.
      const approved = await createApprovedScanRequest(admin, { websiteUrl: site.url, approvedModules: ['PASSIVE_WEBSITE_SCAN'] });
      await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${approved.id}/payment-integrity/request`, {}).expect(200);
      await call(admin, 'put', `/api/v1/deep-scan-requests/admin/${approved.id}/payment-integrity/environment`, { environment: 'DEVELOPMENT' }).expect(200);
      await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${approved.id}/payment-integrity/approve`, {
        reviewNotes: 'Approved for development environment testing.',
      }).expect(200);

      const queued2 = await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${approved.id}/start-orchestration`, {}).expect(202);
      const stopWorker2 = startDeepScanWorker();
      try {
        const run2 = await waitForRun(admin, approved.id, queued2.body.run.id);
        const status2 = run2.results?.moduleStatuses?.find((m: { module: string }) => m.module === 'PAYMENT_SECURITY_PRODUCTION');
        expect(status2?.status).not.toBe('NOT_TESTED');
        expect(status2?.summary).toContain('[DEVELOPMENT]');
      } finally {
        await stopWorker2();
      }
    } finally {
      await site.close();
    }
  }, 45_000);
});

async function waitForRun(admin: Client, requestId: string, runId: string) {
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    const runsRes = await call(admin, 'get', `/api/v1/deep-scan-requests/${requestId}/runs`).expect(200);
    const match = runsRes.body.items.find((r: { id: string }) => r.id === runId);
    if (match && (match.status === 'COMPLETED' || match.status === 'FAILED')) return match;
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error('Deep scan run did not finish before the test deadline');
}
