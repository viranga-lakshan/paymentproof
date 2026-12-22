import { randomUUID } from 'node:crypto';
import { prisma } from '@paymentproof/database';
import { sha256Hex } from '@paymentproof/security-utils';
import { describe, expect, it } from 'vitest';
import { decryptApiAuthzConfig } from '../src/modules/deep-scan-requests/website-config';
import { startDeepScanWorker } from '../src/modules/deep-scan-requests/worker';
import { call, createApprovedScanRequest, enableMfa, signupWithOrg, startLabSite } from './helpers';

describe('admin-controlled website security configuration & orchestration', () => {
  it('allows simple client submission (URL + email only) and blocks non-admin / non-MFA config access', async () => {
    const adminUser = await signupWithOrg('Admin Notified Org');
    await prisma.user.update({ where: { id: adminUser.userId! }, data: { platformRole: 'SUPER_ADMIN' } });

    const clientUser = await signupWithOrg('Client Org');

    // Client submits only websiteUrl + email.
    const submitted = await call(clientUser, 'post', '/api/v1/deep-scan-requests/submit', {
      websiteUrl: 'https://client-shop.example',
      email: 'client-owner@example.test',
    }).expect(201);
    expect(submitted.body.request.status).toBe('PENDING_REVIEW');
    expect(submitted.body.request.contactEmail).toBe('client-owner@example.test');
    expect(submitted.body.passiveScan.id).toBeTruthy();

    // Rejects private IP / localhost submissions.
    await call(clientUser, 'post', '/api/v1/deep-scan-requests/submit', {
      websiteUrl: 'http://10.0.0.5',
      email: 'client-owner@example.test',
    }).expect(422);

    // Non-SUPER_ADMIN is blocked from admin config endpoints.
    await call(clientUser, 'get', `/api/v1/deep-scan-requests/admin/${submitted.body.request.id}/config`).expect(403);
    await call(clientUser, 'put', `/api/v1/deep-scan-requests/admin/${submitted.body.request.id}/api-credentials`, {
      authType: 'BEARER',
      unauthenticatedPath: '/api/me',
      ownerResourcePath: '/api/a',
      crossTenantResourcePath: '/api/b',
      ownerBearerToken: 'owner-secret-token-12345',
      otherTenantBearerToken: 'other-secret-token-12345',
    }).expect(403);

    // SUPER_ADMIN without MFA is blocked by requireMfa.
    const noMfa = await call(adminUser, 'get', `/api/v1/deep-scan-requests/admin/${submitted.body.request.id}/config`).expect(403);
    expect(noMfa.body.error.code).toBe('MFA_REQUIRED');

    // Admin notification was created.
    const notifCount = await prisma.notification.count({
      where: { userId: adminUser.userId!, type: 'WEBSITE_REVIEW_PENDING' },
    });
    expect(notifCount).toBeGreaterThanOrEqual(1);
  });

  it('encrypts API & DB credentials at rest, masks responses, supports deletion, and enforces DB host/TLS rules', async () => {
    const admin = await signupWithOrg('Security Admin Org');
    await enableMfa(admin);
    await prisma.user.update({ where: { id: admin.userId! }, data: { platformRole: 'SUPER_ADMIN' } });

    const reqRecord = await createApprovedScanRequest(admin, {
      websiteUrl: 'https://configured.example.test',
      approvedModules: ['PASSIVE_WEBSITE_SCAN', 'SQL_INJECTION_SAFE', 'API_SECURITY', 'DATABASE_METADATA'],
    });

    await call(admin, 'put', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/config`, {
      sqlInjectionEnabled: true,
      xssReflectionEnabled: true,
      ssrfCallbackEnabled: false,
      apiAuthzEnabled: true,
      databaseMetadataEnabled: true,
      dbConnectionTimeoutMs: 4000,
    }).expect(200);

    const ownerToken = 'super-secret-owner-token-9876';
    const otherToken = 'super-secret-other-token-5432';
    const savedApi = await call(admin, 'put', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/api-credentials`, {
      authType: 'BEARER',
      unauthenticatedPath: '/api/me',
      ownerResourcePath: '/api/tenants/A/orders/1',
      crossTenantResourcePath: '/api/tenants/A/orders/2',
      endpoints: ['/api/me', '/api/tenants/A/orders/1'],
      accountAEmail: 'test-a@example.test',
      accountAPassword: 'AccountAPassword!123',
      accountBEmail: 'test-b@example.test',
      accountBPassword: 'AccountBPassword!456',
      ownerBearerToken: ownerToken,
      otherTenantBearerToken: otherToken,
    }).expect(200);

    // Never expose plaintext tokens or passwords in API responses.
    const responseJson = JSON.stringify(savedApi.body);
    expect(responseJson).not.toContain(ownerToken);
    expect(responseJson).not.toContain(otherToken);
    expect(responseJson).not.toContain('AccountAPassword!123');
    expect(responseJson).not.toContain('AccountBPassword!456');
    expect(savedApi.body.config.apiAuthz.configured).toBe(true);
    expect(savedApi.body.config.apiAuthz.ownerTokenMask).toBe('••••••••9876');
    expect(savedApi.body.config.apiAuthz.hasAccountAPassword).toBe(true);

    // Raw DB column is encrypted, not plaintext.
    const rawRow = await prisma.websiteSecurityConfig.findUniqueOrThrow({ where: { requestId: reqRecord.id } });
    expect(rawRow.apiAuthzConfigEnc).toBeTruthy();
    expect(rawRow.apiAuthzConfigEnc).not.toContain(ownerToken);
    expect(rawRow.apiAuthzConfigEnc).not.toContain('AccountAPassword!123');

    // Delete credentials works cleanly.
    const deletedApi = await call(admin, 'delete', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/api-credentials`).expect(200);
    expect(deletedApi.body.config.apiAuthz.configured).toBe(false);

    // Unallowlisted DB host rejected.
    const badHost = await call(admin, 'put', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/database-config`, {
      connectionString: 'postgresql://readonly:secret@unapproved-db.example:5432/app?sslmode=require',
      timeoutMs: 5000,
    }).expect(422);
    expect(badHost.body.error.code).toBe('DATABASE_HOST_NOT_ALLOWED');
  });

  it('orchestrates modules, marks unconfigured modules CONFIGURATION_MISSING, records callback hits, and renders consolidated PDF', async () => {
    const admin = await signupWithOrg('Orchestration Org');
    await enableMfa(admin);
    await prisma.user.update({ where: { id: admin.userId! }, data: { platformRole: 'SUPER_ADMIN' } });

    const site = await startLabSite((req, res) => {
      if ((req.url ?? '').includes("'")) {
        res.writeHead(500, { 'content-type': 'text/html' });
        return res.end('ERROR: SQL syntax error near quote');
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      return res.end('<html><body><a href="/search?q=shoes">Search</a></body></html>');
    }, 8443);

    try {
      const reqRecord = await createApprovedScanRequest(admin, {
        websiteUrl: site.url,
        approvedModules: ['PASSIVE_WEBSITE_SCAN', 'SQL_INJECTION_SAFE', 'SSRF_CALLBACK_SAFE', 'API_SECURITY', 'DATABASE_METADATA'],
      });

      const queued = await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/start-orchestration`, {}).expect(202);
      const stopWorker = startDeepScanWorker();
      try {
        let finished: { status: string; results?: { moduleStatuses?: Array<{ module: string; status: string }> } } | undefined;
        const deadline = Date.now() + 30_000;
        while (Date.now() < deadline) {
          const runsRes = await call(admin, 'get', `/api/v1/deep-scan-requests/${reqRecord.id}/runs`).expect(200);
          const match = runsRes.body.items.find((r: { id: string }) => r.id === queued.body.run.id);
          if (match && (match.status === 'COMPLETED' || match.status === 'FAILED')) {
            finished = match;
            break;
          }
          await new Promise((r) => setTimeout(r, 150));
        }
        expect(finished?.status).toBe('COMPLETED');
        const statuses = finished?.results?.moduleStatuses ?? [];
        expect(statuses.find((m) => m.module === 'PASSIVE_WEBSITE_SCAN')?.status).toBe('COMPLETED');
        expect(statuses.find((m) => m.module === 'SQL_INJECTION_SAFE')?.status).toBe('COMPLETED');
        expect(statuses.find((m) => m.module === 'XSS_REFLECTION_SAFE')?.status).toBe('NOT_TESTED');
        // Unconfigured modules must never be marked COMPLETED.
        expect(statuses.find((m) => m.module === 'API_SECURITY')?.status).toBe('CONFIGURATION_MISSING');
        expect(statuses.find((m) => m.module === 'DATABASE_METADATA')?.status).toBe('CONFIGURATION_MISSING');

        // Verify SSRF callback token endpoint + consolidated PDF report sections.
        const rawToken = 'B'.repeat(40);
        const cbId = randomUUID();
        await prisma.ssrfCallbackToken.create({
          data: {
            id: cbId,
            organizationId: admin.orgId!,
            requestId: reqRecord.id,
            tokenHash: sha256Hex(rawToken),
            expiresAt: new Date(Date.now() + 86400_000),
          },
        });
        await call(admin, 'get', `/api/v1/ssrf-callback/${rawToken}`).expect(204);
        const cbRow = await prisma.ssrfCallbackToken.findUniqueOrThrow({ where: { id: cbId } });
        expect(cbRow.hitCount).toBe(1);

        // The PDF is now rendered as a real, compressed document via headless
        // Chromium (see pdf-report.ts), so its section headings are no longer
        // literal bytes in the file; that content is covered directly against
        // the renderer's HTML output in pdf-report.test.ts. Here we verify the
        // route actually serves a valid, non-trivial, correctly-hashed PDF for
        // this specific completed run — i.e. that orchestration results really
        // flow into report generation end-to-end.
        const pdfRes = await call(admin, 'get', `/api/v1/deep-scan-requests/runs/${queued.body.run.id}/report.pdf`).expect(200);
        expect(pdfRes.headers['content-type']).toContain('application/pdf');
        const pdfBytes: Buffer = Buffer.isBuffer(pdfRes.body) ? pdfRes.body : Buffer.from(String(pdfRes.text ?? ''), 'binary');
        expect(pdfBytes.subarray(0, 5).toString('ascii')).toBe('%PDF-');
        expect(pdfBytes.length).toBeGreaterThan(2_000);
        expect(pdfRes.headers['x-report-sha256']).toBe(sha256Hex(pdfBytes));
      } finally {
        await stopWorker();
      }
    } finally {
      await site.close();
    }
  }, 45_000);

  it('lets an admin enable, keep and disable payment / token-capability / DOM-XSS tags on an existing website', async () => {
    const admin = await signupWithOrg('Tag Toggle Org');
    await enableMfa(admin);
    await prisma.user.update({ where: { id: admin.userId! }, data: { platformRole: 'SUPER_ADMIN' } });
    const reqRecord = await createApprovedScanRequest(admin, {
      websiteUrl: 'https://tags.example.test',
      approvedModules: ['PASSIVE_WEBSITE_SCAN'],
    });
    const base = { sqlInjectionEnabled: false, xssReflectionEnabled: false, ssrfCallbackEnabled: false, apiAuthzEnabled: false, databaseMetadataEnabled: false };
    const url = `/api/v1/deep-scan-requests/admin/${reqRecord.id}/config`;
    const modulesOf = async () => ((await prisma.deepScanRequest.findUnique({ where: { id: reqRecord.id } }))!.approvedModules as string[]);

    const enabled = await call(admin, 'put', url, { ...base, paymentPriceIntegrityEnabled: true, tokenCapabilityEnabled: true, domXssEnabled: true }).expect(200);
    expect(enabled.body.config).toMatchObject({ paymentPriceIntegrityEnabled: true, tokenCapabilityEnabled: true, domXssEnabled: true });
    expect(await modulesOf()).toEqual(expect.arrayContaining(['PAYMENT_PRICE_INTEGRITY', 'TOKEN_API_CAPABILITY', 'DOM_XSS_BROWSER']));

    // A later save that omits the flags must not silently drop them.
    await call(admin, 'put', url, { ...base, sqlInjectionEnabled: true }).expect(200);
    expect(await modulesOf()).toEqual(expect.arrayContaining(['PAYMENT_PRICE_INTEGRITY', 'TOKEN_API_CAPABILITY', 'DOM_XSS_BROWSER', 'SQL_INJECTION_SAFE']));
    const read = await call(admin, 'get', url).expect(200);
    expect(read.body.config).toMatchObject({ paymentPriceIntegrityEnabled: true, domXssEnabled: true });

    // Explicit false removes a tag.
    await call(admin, 'put', url, { ...base, paymentPriceIntegrityEnabled: false }).expect(200);
    const after = await modulesOf();
    expect(after).not.toContain('PAYMENT_PRICE_INTEGRITY');
    expect(after).toContain('DOM_XSS_BROWSER');
  }, 45_000);

  it('gates PAYMENT_ACTIVE_TAMPERING behind the dedicated activeTamperingAuthorized confirmation, not just a checkbox', async () => {
    const admin = await signupWithOrg('Active Tampering Toggle Org');
    await enableMfa(admin);
    await prisma.user.update({ where: { id: admin.userId! }, data: { platformRole: 'SUPER_ADMIN' } });
    const reqRecord = await createApprovedScanRequest(admin, {
      websiteUrl: 'https://tampering-tags.example.test',
      approvedModules: ['PASSIVE_WEBSITE_SCAN'],
    });
    const base = { sqlInjectionEnabled: false, xssReflectionEnabled: false, ssrfCallbackEnabled: false, apiAuthzEnabled: false, databaseMetadataEnabled: false };
    const url = `/api/v1/deep-scan-requests/admin/${reqRecord.id}/config`;
    const modulesOf = async () => ((await prisma.deepScanRequest.findUnique({ where: { id: reqRecord.id } }))!.approvedModules as string[]);

    // Default: never on.
    const initial = await call(admin, 'get', url).expect(200);
    expect(initial.body.config.activeTamperingAuthorized).toBe(false);
    expect(await modulesOf()).not.toContain('PAYMENT_ACTIVE_TAMPERING');

    const enabled = await call(admin, 'put', url, { ...base, activeTamperingAuthorized: true }).expect(200);
    expect(enabled.body.config).toMatchObject({ activeTamperingAuthorized: true });
    expect(await modulesOf()).toContain('PAYMENT_ACTIVE_TAMPERING');

    // A later save that omits the flag must not silently drop it.
    await call(admin, 'put', url, { ...base, sqlInjectionEnabled: true }).expect(200);
    expect(await modulesOf()).toEqual(expect.arrayContaining(['PAYMENT_ACTIVE_TAMPERING', 'SQL_INJECTION_SAFE']));

    // Explicit false removes the tag and the stored confirmation.
    await call(admin, 'put', url, { ...base, activeTamperingAuthorized: false }).expect(200);
    const after = await modulesOf();
    expect(after).not.toContain('PAYMENT_ACTIVE_TAMPERING');
    const readAfter = await call(admin, 'get', url).expect(200);
    expect(readAfter.body.config.activeTamperingAuthorized).toBe(false);
  }, 45_000);

  it('auto signs in for SESSION_LOGIN sites instead of requiring a manually pasted token', async () => {
    const admin = await signupWithOrg('Auto Login Org');
    await enableMfa(admin);
    await prisma.user.update({ where: { id: admin.userId! }, data: { platformRole: 'SUPER_ADMIN' } });

    const site = await startLabSite((req, res) => {
      if (req.url === '/api/auth/login' && req.method === 'POST') {
        let raw = '';
        req.on('data', (c) => (raw += c));
        req.on('end', () => {
          const parsed = JSON.parse(raw) as { email?: string; password?: string };
          if (parsed.password !== 'CorrectHorse!123') return res.writeHead(401).end();
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ token: 'freshly-issued-session-token' }));
        });
        return;
      }
      if (req.url === '/api/me') {
        // SESSION_LOGIN identities are replayed as a Cookie header, not Authorization.
        if (req.headers.cookie !== 'session=freshly-issued-session-token') return res.writeHead(401, { 'content-type': 'application/json' }).end('{"error":"unauth"}');
        return res.writeHead(200, { 'content-type': 'application/json' }).end('{"id":"user-a"}');
      }
      res.writeHead(404).end();
    });

    try {
      const reqRecord = await createApprovedScanRequest(admin, {
        websiteUrl: site.url,
        approvedScope: ['127.0.0.1'],
        approvedModules: ['PASSIVE_WEBSITE_SCAN', 'API_SECURITY'],
      });

      // No manual token is supplied: only the site's own login shape and a test account.
      const saved = await call(admin, 'put', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/api-credentials`, {
        authType: 'SESSION_LOGIN',
        unauthenticatedPath: '/api/me',
        ownerResourcePath: '/api/me',
        crossTenantResourcePath: '/api/me',
        accountAEmail: 'owner@example.test',
        accountAPassword: 'CorrectHorse!123',
        loginPath: '/api/auth/login',
      }).expect(200);
      expect(saved.body.config.apiAuthz.configured).toBe(true);
      expect(saved.body.config.apiAuthz.ownerTokenMask).toBeNull();

      const verified = await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/verify-credentials`).expect(200);
      expect(verified.body.verification.autoLogin.accountA.success).toBe(true);
      expect(verified.body.verification.accountA.status).toBe('VERIFIED');
      // The plaintext token the login endpoint issued must never reach the API response.
      expect(JSON.stringify(verified.body)).not.toContain('freshly-issued-session-token');

      // The fresh token was actually persisted (encrypted), not just used transiently.
      const row = await prisma.websiteSecurityConfig.findUniqueOrThrow({ where: { requestId: reqRecord.id } });
      const decrypted = decryptApiAuthzConfig(reqRecord.id, row.apiAuthzConfigEnc!);
      expect(decrypted.ownerBearerToken).toBe('freshly-issued-session-token');
    } finally {
      await site.close();
    }
  }, 45_000);
});
