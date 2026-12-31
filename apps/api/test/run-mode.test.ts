import { prisma } from '@paymentproof/database';
import { describe, expect, it } from 'vitest';
import {
  IMPLEMENTED_DEEP_SCAN_MODULES,
} from '../src/modules/deep-scan-requests/module-tags';
import {
  MODULE_TIERS,
  effectiveRunMode,
  fullTierModules,
  requiresFullConfirmation,
  tierForModule,
} from '../src/modules/deep-scan-requests/run-mode';
import { call, createApprovedScanRequest, enableMfa, signupWithOrg } from './helpers';

describe('run-mode classification (safety constraint #3)', () => {
  it('classifies every implemented module tag', () => {
    const unclassified = IMPLEMENTED_DEEP_SCAN_MODULES.filter((m) => !(m in MODULE_TIERS));
    expect(unclassified).toEqual([]);
  });

  it('assigns the expected tiers to representative tags', () => {
    expect(tierForModule('PASSIVE_WEBSITE_SCAN')).toBe('PASSIVE');
    expect(tierForModule('PAYMENT_PRICE_INTEGRITY')).toBe('PASSIVE');
    expect(tierForModule('SQL_INJECTION_SAFE')).toBe('SAFE_ACTIVE');
    expect(tierForModule('STORED_XSS_SAFE')).toBe('SAFE_ACTIVE');
    expect(tierForModule('API_GRAPHQL_AUTHZ_TESTS')).toBe('SAFE_ACTIVE');
    expect(tierForModule('PAYMENT_ACTIVE_TAMPERING')).toBe('FULL');
    expect(tierForModule('MUTATING_AUTHZ_TESTS')).toBe('FULL');
    expect(tierForModule('WORKFLOW_BYPASS_TEST')).toBe('FULL');
    // Unknown tags default to the safest tier.
    expect(tierForModule('SOMETHING_UNKNOWN')).toBe('PASSIVE');
  });

  it('derives the most intrusive tier present and never escalates beyond it', () => {
    expect(effectiveRunMode([])).toBe('PASSIVE');
    expect(effectiveRunMode(null)).toBe('PASSIVE');
    expect(effectiveRunMode(['PASSIVE_WEBSITE_SCAN', 'PAYMENT_PRICE_INTEGRITY'])).toBe('PASSIVE');
    expect(effectiveRunMode(['PASSIVE_WEBSITE_SCAN', 'SQL_INJECTION_SAFE'])).toBe('SAFE_ACTIVE');
    expect(effectiveRunMode(['PASSIVE_WEBSITE_SCAN', 'SQL_INJECTION_SAFE', 'PAYMENT_ACTIVE_TAMPERING'])).toBe('FULL');
    expect(requiresFullConfirmation(['PASSIVE_WEBSITE_SCAN', 'SQL_INJECTION_SAFE'])).toBe(false);
    expect(requiresFullConfirmation(['SQL_INJECTION_SAFE', 'PAYMENT_REFUND_ABUSE_TEST'])).toBe(true);
    expect(fullTierModules(['SQL_INJECTION_SAFE', 'PAYMENT_ACTIVE_TAMPERING', 'MUTATING_AUTHZ_TESTS'])).toEqual([
      'PAYMENT_ACTIVE_TAMPERING',
      'MUTATING_AUTHZ_TESTS',
    ]);
  });
});

describe('start-orchestration FULL-mode confirmation gate', () => {
  it('queues PASSIVE/SAFE_ACTIVE runs with no confirmation, and requires per-host confirmation only for FULL', async () => {
    const admin = await signupWithOrg('Run Mode Gate Org');
    await enableMfa(admin);
    await prisma.user.update({ where: { id: admin.userId! }, data: { platformRole: 'SUPER_ADMIN' } });

    // SAFE_ACTIVE request: starts with an empty body (existing behaviour, unchanged).
    const safeReq = await createApprovedScanRequest(admin, {
      websiteUrl: 'https://safe-mode.example.test',
      approvedModules: ['PASSIVE_WEBSITE_SCAN', 'SQL_INJECTION_SAFE'],
    });
    const safeStart = await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${safeReq.id}/start-orchestration`, {}).expect(202);
    expect(safeStart.body.run.runMode).toBe('SAFE_ACTIVE');

    // FULL request: enabling activeTamperingAuthorized adds PAYMENT_ACTIVE_TAMPERING to approvedModules.
    const fullReq = await createApprovedScanRequest(admin, {
      websiteUrl: 'https://full-mode.example.test',
      approvedModules: ['PASSIVE_WEBSITE_SCAN'],
    });
    const cfgUrl = `/api/v1/deep-scan-requests/admin/${fullReq.id}/config`;
    const base = { sqlInjectionEnabled: false, xssReflectionEnabled: false, ssrfCallbackEnabled: false, apiAuthzEnabled: false, databaseMetadataEnabled: false };
    const enabled = await call(admin, 'put', cfgUrl, { ...base, activeTamperingAuthorized: true }).expect(200);
    expect(enabled.body.config.runMode).toBe('FULL');
    expect(enabled.body.config.fullTierModules).toContain('PAYMENT_ACTIVE_TAMPERING');

    const cfgRead = await call(admin, 'get', cfgUrl).expect(200);
    expect(cfgRead.body.config.runMode).toBe('FULL');

    const startUrl = `/api/v1/deep-scan-requests/admin/${fullReq.id}/start-orchestration`;

    // No confirmation -> rejected, and nothing is queued.
    const rejected = await call(admin, 'post', startUrl, {}).expect(422);
    expect(rejected.body.error.code).toBe('FULL_MODE_CONFIRMATION_REQUIRED');

    // Wrong host -> rejected.
    const wrongHost = await call(admin, 'post', startUrl, { fullModeConfirmed: true, confirmedHost: 'not-the-host.example.test' }).expect(422);
    expect(wrongHost.body.error.code).toBe('FULL_MODE_CONFIRMATION_REQUIRED');

    // Confirmed flag but false -> rejected.
    const notConfirmed = await call(admin, 'post', startUrl, { fullModeConfirmed: false, confirmedHost: 'full-mode.example.test' }).expect(422);
    expect(notConfirmed.body.error.code).toBe('FULL_MODE_CONFIRMATION_REQUIRED');

    // Nothing was queued by any rejected attempt.
    const runsBefore = await prisma.deepScanRun.count({ where: { requestId: fullReq.id } });
    expect(runsBefore).toBe(0);

    // Correct per-host confirmation -> queued as FULL.
    const accepted = await call(admin, 'post', startUrl, { fullModeConfirmed: true, confirmedHost: 'full-mode.example.test' }).expect(202);
    expect(accepted.body.run.runMode).toBe('FULL');
    expect(accepted.body.run.status).toBe('QUEUED');

    const runsAfter = await prisma.deepScanRun.count({ where: { requestId: fullReq.id } });
    expect(runsAfter).toBe(1);

    // The confirmation is audited.
    const auditRow = await prisma.auditLog.findFirst({
      where: { action: 'deepscan.orchestration_queued', entityId: accepted.body.run.id },
      orderBy: { createdAt: 'desc' },
    });
    expect(auditRow).toBeTruthy();
    expect((auditRow!.metadata as { runMode?: string }).runMode).toBe('FULL');
    expect((auditRow!.metadata as { fullModeConfirmed?: boolean }).fullModeConfirmed).toBe(true);
  }, 45_000);
});
