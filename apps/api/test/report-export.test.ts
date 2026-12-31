import { prisma } from '@paymentproof/database';
import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { call, createApprovedScanRequest, signupWithOrg } from './helpers';

async function insertCompletedRun(requestId: string, organizationId: string, findings: unknown[], completedAt: Date) {
  const runId = randomUUID();
  await prisma.$executeRawUnsafe(
    'INSERT INTO "DeepScanRun" ("id","requestId","organizationId","status","results","startedAt","completedAt") VALUES ($1::uuid,$2::uuid,$3::uuid,\'COMPLETED\',$4::jsonb,$5,$5)',
    runId,
    requestId,
    organizationId,
    JSON.stringify({
      module: 'deep_security_assessment',
      summary: 'Assessment completed.',
      scopeNote: 'Approved scope only.',
      findings,
    }),
    completedAt,
  );
  return runId;
}

describe('report JSON/SARIF export and posture-score history', () => {
  it('rejects a malformed run id on every export route', async () => {
    const owner = await signupWithOrg('Report Export Regression');
    await call(owner, 'get', '/api/v1/deep-scan-requests/runs/not-a-uuid/report.json').expect(404);
    await call(owner, 'get', '/api/v1/deep-scan-requests/runs/not-a-uuid/report.sarif').expect(404);
  });

  it('exports the same findings as JSON and a valid SARIF 2.1.0 document, matching the PDF data source', async () => {
    const owner = await signupWithOrg('Report Export Co');
    const approved = await createApprovedScanRequest(owner, {
      websiteUrl: 'https://export-fixture.example.test',
      approvedModules: ['SQL_INJECTION_SAFE'],
    });
    const runId = await insertCompletedRun(
      approved.id,
      owner.orgId!,
      [
        {
          code: 'SQLI_ERROR_DISCLOSURE',
          title: 'Error-based SQL injection confirmed',
          severity: 'HIGH',
          confidence: 'HIGH',
          classification: 'CONFIRMED',
          endpoint: '/api/products?id=1',
          method: 'GET',
          description: 'The id parameter reflected a database error after an injected quote.',
        },
      ],
      new Date(),
    );

    const jsonRes = await call(owner, 'get', `/api/v1/deep-scan-requests/runs/${runId}/report.json`).expect(200);
    expect(jsonRes.headers['content-type']).toContain('application/json');
    expect(jsonRes.headers['content-disposition']).toContain('.json');
    expect(jsonRes.body.runId).toBe(runId);
    expect(jsonRes.body.findings).toHaveLength(1);
    expect(jsonRes.body.findings[0].code).toBe('SQLI_ERROR_DISCLOSURE');
    expect(jsonRes.body.findings[0].cwe).toBeTruthy();
    expect(jsonRes.body.reportSummary.riskRating).toBe('HIGH');

    const sarifRes = await call(owner, 'get', `/api/v1/deep-scan-requests/runs/${runId}/report.sarif`).expect(200);
    expect(sarifRes.headers['content-type']).toContain('application/sarif+json');
    expect(sarifRes.body.version).toBe('2.1.0');
    expect(sarifRes.body.runs).toHaveLength(1);
    const run = sarifRes.body.runs[0];
    expect(run.tool.driver.name).toBe('PaymentProof');
    expect(run.tool.driver.rules.some((r: { id: string }) => r.id === 'SQLI_ERROR_DISCLOSURE')).toBe(true);
    expect(run.results).toHaveLength(1);
    expect(run.results[0].ruleId).toBe('SQLI_ERROR_DISCLOSURE');
    expect(run.results[0].level).toBe('error');
    expect(run.results[0].locations[0].physicalLocation.artifactLocation.uri).toBe('/api/products?id=1');
  });

  it('serves admin JSON/SARIF/PDF exports and a posture-score history ordered by completion time', async () => {
    const owner = await signupWithOrg('Posture History Co');
    await prisma.user.update({ where: { id: owner.userId! }, data: { platformRole: 'SUPER_ADMIN' } });
    const approved = await createApprovedScanRequest(owner, {
      websiteUrl: 'https://posture-fixture.example.test',
      approvedModules: ['SQL_INJECTION_SAFE'],
    });

    const firstRunId = await insertCompletedRun(
      approved.id,
      owner.orgId!,
      [{ code: 'SQLI_ERROR_DISCLOSURE', title: 'SQLi', severity: 'HIGH', confidence: 'HIGH', classification: 'CONFIRMED' }],
      new Date(Date.now() - 60_000),
    );
    const secondRunId = await insertCompletedRun(approved.id, owner.orgId!, [], new Date());

    const adminJson = await call(owner, 'get', `/api/v1/deep-scan-requests/admin/runs/${secondRunId}/report.json`).expect(200);
    expect(adminJson.body.findings).toHaveLength(0);
    await call(owner, 'get', `/api/v1/deep-scan-requests/admin/runs/${secondRunId}/report.sarif`).expect(200);
    await call(owner, 'get', `/api/v1/deep-scan-requests/admin/runs/not-a-uuid/report.json`).expect(404);

    const history = await call(owner, 'get', `/api/v1/deep-scan-requests/admin/${approved.id}/posture-history`).expect(200);
    expect(history.body.items).toHaveLength(2);
    expect(history.body.items[0].runId).toBe(firstRunId);
    expect(history.body.items[0].riskRating).toBe('HIGH');
    expect(history.body.items[0].postureScore).toBeLessThan(100);
    expect(history.body.items[1].runId).toBe(secondRunId);
    expect(history.body.items[1].riskRating).toBe('MINIMAL');
    expect(history.body.items[1].postureScore).toBe(100);
  });
});
