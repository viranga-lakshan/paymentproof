import { prisma } from '@paymentproof/database';
import { afterEach, describe, expect, it } from 'vitest';
import { setTxtResolverForTests } from '../src/modules/targets/verification';
import { call, createLegacyTestApp, enableMfa, inDays, signupWithOrg as baseSignupWithOrg, startLabSite, targetInput, type Client } from './helpers';

const legacyApp = createLegacyTestApp();
const signupWithOrg = (orgName?: string) => baseSignupWithOrg(orgName, legacyApp);

const APPROVAL = {
  authorizerName: 'Jordan Owner',
  authorizerTitle: 'CTO',
  attestationText: 'I confirm I own this website and authorize PaymentProof testing within the stated scope.',
};

afterEach(() => setTxtResolverForTests(null));

/** Registers a public-style target and verifies it through a stubbed DNS TXT lookup. */
async function dnsVerifiedTarget(c: Client, overrides: Record<string, unknown> = {}) {
  const created = await call(c, 'post', '/api/v1/targets', targetInput(overrides)).expect(201);
  const id = created.body.target.id as string;
  const start = await call(c, 'post', `/api/v1/targets/${id}/verify`, { method: 'DNS_TXT' }).expect(201);
  const { expectedValue, dnsRecordName } = start.body.verification.instructions;
  setTxtResolverForTests(async (name) => (name === dnsRecordName ? [[expectedValue.slice(0, 10), expectedValue.slice(10)]] : []));
  const check = await call(c, 'post', `/api/v1/targets/${id}/verify/check`).expect(200);
  expect(check.body.verified).toBe(true);
  return id;
}

describe('target registration rules', () => {
  it.each([
    [{ url: 'https://203.0.113.10' }, 'IP_TARGET_NOT_ALLOWED'],
    [{ url: 'http://localhost:3000' }, 'NON_PUBLIC_DOMAIN'],
    [{ url: 'http://shop.example.com', environment: 'PRODUCTION' }, 'HTTPS_REQUIRED'],
    [{ approvedScope: ['shop.example.com', 'other-company.com'] }, 'SCOPE_OUTSIDE_DOMAIN'],
    [{ url: 'http://10.0.0.5', environment: 'LOCAL_LAB' }, 'LAB_HOST_NOT_ALLOWED'],
  ])('rejects %j with %s', async (overrides, code) => {
    const c = await signupWithOrg();
    const res = await call(c, 'post', '/api/v1/targets', targetInput(overrides)).expect(422);
    expect(res.body.error.code).toBe(code);
  });

  it('requires an explicit ownership attestation', async () => {
    const c = await signupWithOrg();
    const res = await call(c, 'post', '/api/v1/targets', targetInput({ ownershipAttestation: false })).expect(400);
    expect(res.body.error.code).toBe('VALIDATION_FAILED');
  });

  it('normalises internationalised domains and rejects duplicates', async () => {
    const c = await signupWithOrg();
    const res = await call(c, 'post', '/api/v1/targets', targetInput({ url: 'https://bücher.example' })).expect(201);
    expect(res.body.target.domain).toBe('xn--bcher-kva.example');
    expect(res.body.target.displayDomain).toBe('bücher.example');
    expect(res.body.target.status).toBe('PENDING_VERIFICATION');
    const dup = await call(c, 'post', '/api/v1/targets', targetInput({ url: 'https://xn--bcher-kva.example' })).expect(409);
    expect(dup.body.error.code).toBe('TARGET_EXISTS');
  });
});

describe('domain ownership verification', () => {
  it('verifies a local-lab target via the well-known HTTP file', async () => {
    let body = 'nothing here';
    const site = await startLabSite((req, res) => {
      if (req.url === '/.well-known/paymentproof-verification.txt') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        return res.end(body);
      }
      res.writeHead(404).end();
    });
    try {
      const c = await signupWithOrg();
      const created = await call(c, 'post', '/api/v1/targets', targetInput({ url: site.url, environment: 'LOCAL_LAB' })).expect(201);
      const id = created.body.target.id;
      const start = await call(c, 'post', `/api/v1/targets/${id}/verify`, { method: 'HTTP_FILE' }).expect(201);
      expect(start.body.verification.instructions.fileUrl).toBe(`${site.url}/.well-known/paymentproof-verification.txt`);

      const fail = await call(c, 'post', `/api/v1/targets/${id}/verify/check`).expect(200);
      expect(fail.body.verified).toBe(false);
      expect(fail.body.reason).toMatch(/does not contain/);

      body = `# PaymentProof\n${start.body.verification.instructions.expectedValue}\n`;
      const ok = await call(c, 'post', `/api/v1/targets/${id}/verify/check`).expect(200);
      expect(ok.body.verified).toBe(true);
      expect(ok.body.target.status).toBe('VERIFIED');
      expect(new Date(ok.body.target.verificationExpiresAt).getTime()).toBeGreaterThan(Date.now() + 80 * 86400_000);
    } finally {
      await site.close();
    }
  });

  it('refuses verification redirects that leave the target host', async () => {
    const site = await startLabSite((_req, res) => {
      res.writeHead(302, { location: 'http://attacker.example/token.txt' });
      res.end();
    });
    try {
      const c = await signupWithOrg();
      const created = await call(c, 'post', '/api/v1/targets', targetInput({ url: site.url, environment: 'LOCAL_LAB' })).expect(201);
      await call(c, 'post', `/api/v1/targets/${created.body.target.id}/verify`, { method: 'HTTP_FILE' }).expect(201);
      const res = await call(c, 'post', `/api/v1/targets/${created.body.target.id}/verify/check`).expect(200);
      expect(res.body.verified).toBe(false);
      expect(res.body.reason).toMatch(/network policy.*outside the approved scope/i);
    } finally {
      await site.close();
    }
  });

  it('verifies via DNS TXT (split character-strings joined)', async () => {
    const c = await signupWithOrg();
    const id = await dnsVerifiedTarget(c, { url: 'https://shop.dns-verified.com' });
    const detail = await call(c, 'get', `/api/v1/targets/${id}`).expect(200);
    expect(detail.body.target.verifications[0]).toMatchObject({ method: 'DNS_TXT', status: 'VERIFIED' });
  });
});

describe('target approval', () => {
  it('requires verification, MFA, and records a hashed attestation', async () => {
    const c = await signupWithOrg();
    const created = await call(c, 'post', '/api/v1/targets', targetInput({ url: 'https://shop.approve-me.com' })).expect(201);
    const unverifiedId = created.body.target.id;
    await enableMfa(c);
    const notVerified = await call(c, 'post', `/api/v1/targets/${unverifiedId}/approve`, { ...APPROVAL, level: 'PASSIVE', validUntil: inDays(30) }).expect(422);
    expect(notVerified.body.error.code).toBe('TARGET_NOT_VERIFIED');

    const c2 = await signupWithOrg();
    const id = await dnsVerifiedTarget(c2, { url: 'https://shop.approve-me.com' });
    const noMfa = await call(c2, 'post', `/api/v1/targets/${id}/approve`, { ...APPROVAL, level: 'PASSIVE', validUntil: inDays(30) }).expect(403);
    expect(noMfa.body.error.code).toBe('MFA_REQUIRED');
    await enableMfa(c2);
    const ok = await call(c2, 'post', `/api/v1/targets/${id}/approve`, { ...APPROVAL, level: 'PASSIVE', validUntil: inDays(30) }).expect(200);
    expect(ok.body.target.status).toBe('APPROVED_PASSIVE');
    expect(ok.body.authorization.attestationHash).toMatch(/^[a-f0-9]{64}$/);
    const record = await prisma.authorizationRecord.findUniqueOrThrow({ where: { id: ok.body.authorization.id } });
    expect(record.kind).toBe('TARGET_PASSIVE');
    expect(record.allowedMethods).not.toContain('PAYMENT_LOGIC');
  });

  it('requires DNS proof for wildcard scope when verified only by HTTP file', async () => {
    // Simulate an HTTP_FILE-verified target whose scope extends beyond the exact host.
    const c = await signupWithOrg();
    await enableMfa(c);
    const created = await call(c, 'post', '/api/v1/targets', targetInput({ url: 'https://wild.example.net', approvedScope: ['wild.example.net', '*.wild.example.net'] })).expect(201);
    const id = created.body.target.id;
    await prisma.domainVerification.create({ data: { targetId: id, method: 'HTTP_FILE', token: 't', status: 'VERIFIED', verifiedAt: new Date(), expiresAt: new Date(Date.now() + 86400_000) } });
    await prisma.target.update({ where: { id }, data: { status: 'VERIFIED', verificationExpiresAt: new Date(Date.now() + 30 * 86400_000) } });
    const res = await call(c, 'post', `/api/v1/targets/${id}/approve`, { ...APPROVAL, level: 'DEEP', validUntil: inDays(30) }).expect(422);
    expect(res.body.error.code).toBe('SCOPE_REQUIRES_DNS_VERIFICATION');
  });
});

describe('assessment authorization lifecycle', () => {
  async function approvedTarget(level: 'PASSIVE' | 'DEEP', overrides: Record<string, unknown> = {}) {
    const c = await signupWithOrg();
    const id = await dnsVerifiedTarget(c, { url: 'https://lifecycle.com', approvedScope: ['lifecycle.com', '*.lifecycle.com'], ...overrides });
    await enableMfa(c);
    await call(c, 'post', `/api/v1/targets/${id}/approve`, { ...APPROVAL, level, validUntil: inDays(60) }).expect(200);
    return { c, targetId: id };
  }

  const assessmentInput = (targetId: string, o: Record<string, unknown> = {}) => ({
    targetId,
    name: 'Q4 passive review',
    mode: 'PASSIVE',
    allowedMethods: ['PASSIVE_HTTP', 'TLS_INSPECTION', 'SECURITY_HEADERS'],
    includeScope: ['shop.lifecycle.com'],
    startsAt: new Date().toISOString(),
    expiresAt: inDays(7),
    rateLimitPerMinute: 30,
    ...o,
  });

  it('enforces mode, method, scope and window constraints', async () => {
    const { c, targetId } = await approvedTarget('PASSIVE');
    const cases: Array<[Record<string, unknown>, string]> = [
      [{ mode: 'DEEP' }, 'TARGET_NOT_APPROVED'],
      [{ allowedMethods: ['PASSIVE_HTTP', 'PAYMENT_LOGIC'] }, 'METHOD_REQUIRES_DEEP'],
      [{ includeScope: ['evil.com'] }, 'SCOPE_OUTSIDE_TARGET'],
      [{ includeScope: ['*.com'] }, 'INVALID_SCOPE'],
      [{ expiresAt: inDays(80) }, 'INVALID_WINDOW'],
    ];
    for (const [o, code] of cases) {
      const res = await call(c, 'post', '/api/v1/assessments', assessmentInput(targetId, o));
      expect(res.status, JSON.stringify(res.body)).toBe(422);
      expect(res.body.error.code).toBe(code);
    }
  });

  it('forbids state-changing methods against production', async () => {
    const { c, targetId } = await approvedTarget('DEEP', { environment: 'PRODUCTION' });
    const res = await call(c, 'post', '/api/v1/assessments', assessmentInput(targetId, { mode: 'DEEP', allowedMethods: ['PASSIVE_HTTP', 'PAYMENT_LOGIC'] })).expect(422);
    expect(res.body.error.code).toBe('PRODUCTION_STATE_CHANGE_FORBIDDEN');
    const rate = await call(c, 'post', '/api/v1/assessments', assessmentInput(targetId, { rateLimitPerMinute: 500 })).expect(422);
    expect(rate.body.error.code).toBe('RATE_LIMIT_TOO_HIGH');
  });

  it('runs create → approve → start → cancel with authorization records and jobs', async () => {
    const { c, targetId } = await approvedTarget('PASSIVE');
    const created = await call(c, 'post', '/api/v1/assessments', assessmentInput(targetId, { excludeScope: ['admin.lifecycle.com'] })).expect(201);
    const a = created.body.assessment;
    expect(a.status).toBe('PENDING_APPROVAL');
    expect(a.reference).toMatch(/^PP-\d{4}-[A-Z0-9]{6}$/);
    expect(a.scopeRules.map((r: { type: string; hostPattern: string }) => `${r.type}:${r.hostPattern}`)).toEqual(['INCLUDE:shop.lifecycle.com', 'EXCLUDE:admin.lifecycle.com']);

    const early = await call(c, 'post', `/api/v1/assessments/${a.id}/start`).expect(422);
    expect(early.body.error.code).toBe('INVALID_STATE');

    const approved = await call(c, 'post', `/api/v1/assessments/${a.id}/approve`, { attestationText: 'Scope and window reviewed and approved for passive testing.' }).expect(200);
    expect(approved.body.assessment.status).toBe('APPROVED');
    expect(approved.body.assessment.authorizationRecord.attestationHash).toMatch(/^[a-f0-9]{64}$/);

    const started = await call(c, 'post', `/api/v1/assessments/${a.id}/start`).expect(200);
    expect(started.body.assessment.status).toBe('RUNNING');
    expect(started.body.assessment.scanJobs.map((j: { method: string }) => j.method).sort()).toEqual(['PASSIVE_HTTP', 'SECURITY_HEADERS', 'TLS_INSPECTION']);

    const status = await call(c, 'get', `/api/v1/assessments/${a.id}/status`).expect(200);
    expect(status.body.jobs.every((j: { status: string }) => ['QUEUED', 'RUNNING', 'SUCCEEDED', 'FAILED'].includes(j.status))).toBe(true);

    const cancelled = await call(c, 'post', `/api/v1/assessments/${a.id}/cancel`).expect(200);
    expect(cancelled.body.assessment.status).toBe('CANCELLED');
    expect(cancelled.body.assessment.scanJobs.every((j: { status: string }) => ['CANCELLED', 'SUCCEEDED', 'FAILED'].includes(j.status))).toBe(true);

    const actions = (await prisma.auditLog.findMany({ where: { entityId: a.id }, orderBy: { createdAt: 'asc' } })).map((l) => l.action);
    expect(actions).toEqual(['assessment.created', 'assessment.approved', 'assessment.started', 'assessment.cancelled']);
  });

  it('suspending a target cancels its active assessments and revokes authorizations', async () => {
    const { c, targetId } = await approvedTarget('PASSIVE');
    const created = await call(c, 'post', '/api/v1/assessments', assessmentInput(targetId)).expect(201);
    await call(c, 'post', `/api/v1/targets/${targetId}/suspend`).expect(200);
    const a = await call(c, 'get', `/api/v1/assessments/${created.body.assessment.id}`).expect(200);
    expect(a.body.assessment.status).toBe('CANCELLED');
    const active = await prisma.authorizationRecord.count({ where: { targetId, revokedAt: null } });
    expect(active).toBe(0);
    const again = await call(c, 'post', '/api/v1/assessments', assessmentInput(targetId)).expect(422);
    expect(again.body.error.code).toBe('TARGET_NOT_APPROVED');
  });

  it('expires approvals when ownership verification lapses', async () => {
    const { c, targetId } = await approvedTarget('PASSIVE');
    await prisma.target.update({ where: { id: targetId }, data: { verificationExpiresAt: new Date(Date.now() - 1000) } });
    const res = await call(c, 'post', '/api/v1/assessments', assessmentInput(targetId)).expect(422);
    expect(res.body.error.code).toBe('TARGET_NOT_APPROVED');
    const t = await call(c, 'get', `/api/v1/targets/${targetId}`).expect(200);
    expect(t.body.target.status).toBe('EXPIRED');
  });
});

describe('dashboard overview', () => {
  it('returns live aggregates scoped to the organization', async () => {
    const c = await signupWithOrg();
    await dnsVerifiedTarget(c, { url: 'https://shop.stats.com' });
    await call(c, 'post', '/api/v1/targets', targetInput({ url: 'https://other.stats2.com' })).expect(201);
    const res = await call(c, 'get', '/api/v1/dashboard/overview').expect(200);
    expect(res.body.cards).toMatchObject({ totalTargets: 2, verifiedDomains: 1, completedAssessments: 0, confirmedVulnerabilities: 0 });
    expect(res.body.assessmentActivity).toHaveLength(12);
    expect(res.body.recentActivity.length).toBeGreaterThan(0);
  });
});
