import { describe, expect, it } from 'vitest';
import { runMutatingAuthorizationChecks } from '../src/modules/deep-scan-requests/mutating-authz-tests';
import { startLabSite } from './helpers';
import type { ApiAuthzStoredConfig } from '../src/modules/deep-scan-requests/website-config';

function baseConfig(overrides: Partial<ApiAuthzStoredConfig> = {}): ApiAuthzStoredConfig {
  return {
    authType: 'BEARER',
    unauthenticatedPath: '/api/account/a',
    ownerResourcePath: '/api/account/a',
    crossTenantResourcePath: '/api/account/b',
    endpoints: [],
    ownerBearerToken: 'token-a',
    otherTenantBearerToken: 'token-b',
    mutatingCanaryFieldName: 'nickname',
    mutatingWriteMethod: 'PATCH',
    ...overrides,
  };
}

function readJsonBody(req: import('node:http').IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve) => {
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => {
      try { resolve(JSON.parse(raw || '{}')); } catch { resolve({}); }
    });
  });
}

describe('mutating authorization-boundary tests', () => {
  it('returns NOT_TESTED and sends nothing when mutatingAuthzTestsAuthorized is false', async () => {
    const result = await runMutatingAuthorizationChecks({
      baseUrl: 'https://example.invalid',
      approvedScope: ['example.invalid'],
      ownerResourcePath: '/api/account/a',
      crossTenantResourcePath: '/api/account/b',
      authConfig: baseConfig(),
      mutatingAuthzTestsAuthorized: false,
    });
    expect(result.requestsSent).toBe(0);
    expect(result.findings).toHaveLength(0);
  });

  it('confirms cross-tenant BOLA write, mass assignment and privilege escalation on a vulnerable backend', async () => {
    const accounts: Record<string, Record<string, unknown>> = {
      a: { nickname: 'Alice', role: 'user' },
      b: { nickname: 'Bob', role: 'user' },
    };
    const site = await startLabSite(async (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      const match = u.pathname.match(/^\/api\/account\/(a|b)$/);
      if (!match) { res.writeHead(404).end(); return; }
      const key = match[1]!;
      if (req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(accounts[key]));
        return;
      }
      if (req.method === 'PATCH') {
        // Vulnerable: no ownership/allow-list check, accepts anything from anyone.
        const body = await readJsonBody(req);
        Object.assign(accounts[key]!, body);
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(accounts[key]));
        return;
      }
      res.writeHead(405).end();
    });
    try {
      const result = await runMutatingAuthorizationChecks({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        ownerResourcePath: '/api/account/a',
        crossTenantResourcePath: '/api/account/b',
        authConfig: baseConfig(),
        mutatingAuthzTestsAuthorized: true,
      });
      const crossWrite = result.findings.find((f) => f.code === 'API_CROSS_TENANT_WRITE_CONFIRMED');
      expect(crossWrite).toBeDefined();
      expect(crossWrite?.classification).toBe('CONFIRMED');
      expect(accounts.b!.nickname).toMatch(/^pp-authz-canary-/);

      const privEsc = result.findings.find((f) => f.code === 'API_PRIVILEGE_ESCALATION_CONFIRMED');
      expect(privEsc).toBeDefined();
      expect(privEsc?.classification).toBe('CONFIRMED');
      expect(accounts.a!.role).toBe('admin');
    } finally {
      await site.close();
    }
  });

  it('does not confirm anything on a backend that enforces ownership and field allow-listing', async () => {
    const accounts: Record<string, Record<string, unknown>> = {
      a: { nickname: 'Alice', role: 'user' },
      b: { nickname: 'Bob', role: 'user' },
    };
    const ALLOWED_FIELDS = new Set(['nickname']);
    const site = await startLabSite(async (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      const match = u.pathname.match(/^\/api\/account\/(a|b)$/);
      if (!match) { res.writeHead(404).end(); return; }
      const key = match[1]!;
      const auth = req.headers.authorization ?? '';
      const isOwner = (key === 'a' && auth.includes('token-a')) || (key === 'b' && auth.includes('token-b'));
      if (req.method === 'GET') {
        if (!isOwner) { res.writeHead(403, { 'content-type': 'application/json' }).end('{"error":"forbidden"}'); return; }
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(accounts[key]));
        return;
      }
      if (req.method === 'PATCH') {
        if (!isOwner) { res.writeHead(403, { 'content-type': 'application/json' }).end('{"error":"forbidden"}'); return; }
        const body = await readJsonBody(req);
        for (const [k, v] of Object.entries(body)) {
          if (ALLOWED_FIELDS.has(k)) accounts[key]![k] = v;
        }
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(accounts[key]));
        return;
      }
      res.writeHead(405).end();
    });
    try {
      const result = await runMutatingAuthorizationChecks({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        ownerResourcePath: '/api/account/a',
        crossTenantResourcePath: '/api/account/b',
        authConfig: baseConfig(),
        mutatingAuthzTestsAuthorized: true,
      });
      expect(result.findings.some((f) => f.code === 'API_CROSS_TENANT_WRITE_CONFIRMED')).toBe(false);
      expect(result.findings.some((f) => f.code === 'API_PRIVILEGE_ESCALATION_CONFIRMED')).toBe(false);
      expect(result.findings.some((f) => f.code === 'API_MASS_ASSIGNMENT_FIELD_ACCEPTED')).toBe(false);
      expect(accounts.b!.nickname).toBe('Bob');
      expect(accounts.a!.role).toBe('user');
    } finally {
      await site.close();
    }
  });

  it('confirms BFLA when a lower-privileged account reaches an admin-only endpoint', async () => {
    const site = await startLabSite((req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (u.pathname === '/api/account/a' || u.pathname === '/api/account/b') {
        res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}');
        return;
      }
      if (u.pathname === '/api/admin/users') {
        // Vulnerable: no role check at all.
        res.writeHead(200, { 'content-type': 'application/json' }).end('{"users":[{"id":1}]}');
        return;
      }
      res.writeHead(404).end();
    });
    try {
      const result = await runMutatingAuthorizationChecks({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        ownerResourcePath: '/api/account/a',
        crossTenantResourcePath: '/api/account/b',
        authConfig: baseConfig({ adminOnlyEndpointPath: '/api/admin/users', mutatingCanaryFieldName: undefined }),
        mutatingAuthzTestsAuthorized: true,
      });
      const bfla = result.findings.find((f) => f.code === 'API_BFLA_CONFIRMED');
      expect(bfla).toBeDefined();
      expect(bfla?.classification).toBe('CONFIRMED');
    } finally {
      await site.close();
    }
  });

  it('does not run cross-tenant/mass-assignment checks when Account A and B are not distinct', async () => {
    const site = await startLabSite((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}');
    });
    try {
      const result = await runMutatingAuthorizationChecks({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        ownerResourcePath: '/api/account/a',
        crossTenantResourcePath: '/api/account/b',
        authConfig: baseConfig({ otherTenantBearerToken: 'token-a' }),
        mutatingAuthzTestsAuthorized: true,
      });
      expect(result.findings.some((f) => f.code === 'API_IDENTITIES_NOT_DISTINCT')).toBe(true);
      expect(result.findings.some((f) => f.code === 'API_CROSS_TENANT_WRITE_CONFIRMED')).toBe(false);
    } finally {
      await site.close();
    }
  });
});
