import { prisma } from '@paymentproof/database';
import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { runScriptChangeMonitor } from '../src/modules/deep-scan-requests/script-change-monitor';
import { createApprovedScanRequest, signupWithOrg, startLabSite } from './helpers';

async function seedPriorCompletedRun(requestId: string, organizationId: string, scriptBaseline: unknown[]) {
  await prisma.$executeRawUnsafe(
    'INSERT INTO "DeepScanRun" ("id","requestId","organizationId","status","results","startedAt","completedAt") VALUES ($1::uuid,$2::uuid,$3::uuid,\'COMPLETED\',$4::jsonb,NOW(),NOW())',
    randomUUID(), requestId, organizationId, JSON.stringify({ scriptBaseline, findings: [] }),
  );
}

describe('Magecart-style script-change monitoring', () => {
  it('establishes a baseline with no findings when no prior scan exists', async () => {
    const owner = await signupWithOrg('Script Monitor No Baseline Org');
    const site = await startLabSite((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><head><script src="https://cdn.example.com/widget.js"></script></head></html>');
    });
    try {
      const reqRecord = await createApprovedScanRequest(owner, { websiteUrl: site.url, approvedModules: ['SCRIPT_CHANGE_MONITOR_SAFE'] });
      const result = await runScriptChangeMonitor(site.url, ['127.0.0.1'], reqRecord.id, owner.orgId!);
      expect(result.findings).toHaveLength(0);
      expect(result.scriptBaseline.some((s) => s.url === 'https://cdn.example.com/widget.js')).toBe(true);
    } finally {
      await site.close();
    }
  });

  it('flags a new third-party script that was not in the prior baseline', async () => {
    const owner = await signupWithOrg('Script Monitor New Script Org');
    const site = await startLabSite((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><head><script src="https://cdn.example.com/widget.js"></script><script src="https://evil.example.net/skimmer.js"></script></head></html>');
    });
    try {
      const reqRecord = await createApprovedScanRequest(owner, { websiteUrl: site.url, approvedModules: ['SCRIPT_CHANGE_MONITOR_SAFE'] });
      await seedPriorCompletedRun(reqRecord.id, owner.orgId!, [{ url: 'https://cdn.example.com/widget.js', origin: 'third-party' }]);
      const result = await runScriptChangeMonitor(site.url, ['127.0.0.1'], reqRecord.id, owner.orgId!);
      expect(result.findings.some((f) => f.code === 'SCRIPT_NEW_THIRD_PARTY_SCRIPT' && f.evidence.url === 'https://evil.example.net/skimmer.js')).toBe(true);
    } finally {
      await site.close();
    }
  });

  it('does not flag a third-party script that was already in the prior baseline', async () => {
    const owner = await signupWithOrg('Script Monitor Unchanged Org');
    const site = await startLabSite((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><head><script src="https://cdn.example.com/widget.js"></script></head></html>');
    });
    try {
      const reqRecord = await createApprovedScanRequest(owner, { websiteUrl: site.url, approvedModules: ['SCRIPT_CHANGE_MONITOR_SAFE'] });
      await seedPriorCompletedRun(reqRecord.id, owner.orgId!, [{ url: 'https://cdn.example.com/widget.js', origin: 'third-party' }]);
      const result = await runScriptChangeMonitor(site.url, ['127.0.0.1'], reqRecord.id, owner.orgId!);
      expect(result.findings).toHaveLength(0);
    } finally {
      await site.close();
    }
  });
});
