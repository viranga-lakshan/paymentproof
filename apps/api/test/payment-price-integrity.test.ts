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

describe('payment & price integrity assessment: a plain checkbox like every other optional module', () => {
  it('checkbox at intake adds PAYMENT_PRICE_INTEGRITY to requested (and, when approved immediately, approved) modules', async () => {
    const admin = await makeAdmin('PPI Intake Org');
    const created = await call(admin, 'post', '/api/v1/deep-scan-requests/admin', {
      organizationId: admin.orgId,
      contactEmail: 'owner@ppi-intake.example.test',
      websiteUrl: 'https://ppi-intake.example.test',
      includePaymentPriceIntegrity: true,
      approveImmediately: true,
    }).expect(201);
    expect(created.body.request.status).toBe('APPROVED');
    expect(created.body.request.requestedModules).toContain('PAYMENT_PRICE_INTEGRITY');
    expect(created.body.request.approvedModules).toContain('PAYMENT_PRICE_INTEGRITY');

    const list = await call(admin, 'get', '/api/v1/deep-scan-requests/admin').expect(200);
    const item = list.body.items.find((i: { id: string }) => i.id === created.body.request.id);
    expect(item.securityConfig.paymentPriceIntegrityEnabled).toBe(true);
  });

  it('defaults to unchecked when the checkbox is not ticked', async () => {
    const admin = await makeAdmin('PPI Unchecked Org');
    const created = await call(admin, 'post', '/api/v1/deep-scan-requests/admin', {
      organizationId: admin.orgId,
      contactEmail: 'owner@ppi-unchecked.example.test',
      websiteUrl: 'https://ppi-unchecked.example.test',
      approveImmediately: true,
    }).expect(201);
    expect(created.body.request.requestedModules).not.toContain('PAYMENT_PRICE_INTEGRITY');

    const list = await call(admin, 'get', '/api/v1/deep-scan-requests/admin').expect(200);
    const item = list.body.items.find((i: { id: string }) => i.id === created.body.request.id);
    expect(item.securityConfig.paymentPriceIntegrityEnabled).toBe(false);
  });

  it('admin can toggle the flag later via the module & scope config panel, and it flows into approvedModules once approved', async () => {
    const admin = await makeAdmin('PPI Config Org');
    const reqRecord = await createApprovedScanRequest(admin, { websiteUrl: 'https://ppi-config.example.test' });

    const updated = await call(admin, 'put', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/config`, {
      sqlInjectionEnabled: false,
      xssReflectionEnabled: false,
      ssrfCallbackEnabled: false,
      apiAuthzEnabled: false,
      databaseMetadataEnabled: false,
      paymentPriceIntegrityEnabled: true,
    }).expect(200);
    expect(updated.body.config.paymentPriceIntegrityEnabled).toBe(true);

    const row = await prisma.deepScanRequest.findUniqueOrThrow({ where: { id: reqRecord.id } });
    expect(row.requestedModules).toContain('PAYMENT_PRICE_INTEGRITY');
    expect(row.approvedModules).toContain('PAYMENT_PRICE_INTEGRITY');
  });

  it('never runs the payment & price integrity engine when the module is not approved, and runs it once it is', async () => {
    const admin = await makeAdmin('PPI Orchestration Org');
    const site = await startLabSite((req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      return res.end('<html><body>lab site</body></html>');
    }, 8445);

    try {
      // -- Run 1: website approved, PAYMENT_PRICE_INTEGRITY not among approved modules -> NOT_TESTED.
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

      // -- Run 2: PAYMENT_PRICE_INTEGRITY approved alongside the website -> module actually executes.
      const approved = await createApprovedScanRequest(admin, {
        websiteUrl: site.url,
        approvedModules: ['PASSIVE_WEBSITE_SCAN', 'PAYMENT_PRICE_INTEGRITY'],
      });
      const queued2 = await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${approved.id}/start-orchestration`, {}).expect(202);
      const stopWorker2 = startDeepScanWorker();
      try {
        const run2 = await waitForRun(admin, approved.id, queued2.body.run.id);
        const status2 = run2.results?.moduleStatuses?.find((m: { module: string }) => m.module === 'PAYMENT_SECURITY_PRODUCTION');
        expect(status2?.status).not.toBe('NOT_TESTED');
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
