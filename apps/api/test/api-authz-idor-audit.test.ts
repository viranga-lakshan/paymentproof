import { describe, expect, it } from 'vitest';
import { inspectJwtClaims, runReadOnlyApiAuthorizationChecks } from '../src/modules/deep-scan-requests/api-authz-live';
import { startLabSite } from './helpers';

function makeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${header}.${body}.synthetic-signature`;
}

describe('Account A/B JWT validation and cross-tenant IDOR false-positive prevention', () => {
  it('detects expired JWTs and identical Account A/B subjects without emitting CONFIRMED IDOR', async () => {
    const futureExp = Math.floor(Date.now() / 1000) + 3600;
    const pastExp = Math.floor(Date.now() / 1000) - 3600;
    const tokenA = makeJwt({ sub: 'user-a', email: 'a@example.com', exp: futureExp });
    const tokenSameSub = makeJwt({ sub: 'user-a', email: 'a@example.com', exp: futureExp });
    const tokenExpiredB = makeJwt({ sub: 'user-b', email: 'b@example.com', exp: pastExp });

    expect(inspectJwtClaims(tokenExpiredB).expired).toBe(true);

    const site = await startLabSite((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ items: [{ id: 1 }] }));
    }, 8084);

    try {
      const sameSubRes = await runReadOnlyApiAuthorizationChecks({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        unauthenticatedPath: '/api/orders/1',
        ownerResourcePath: '/api/orders/1',
        crossTenantResourcePath: '/api/orders/1',
        ownerBearerToken: tokenA,
        otherTenantBearerToken: tokenSameSub,
      });
      expect(sameSubRes.distinctIdentities).toBe(false);
      expect(sameSubRes.findings.some((f) => f.code === 'API_IDENTITIES_NOT_DISTINCT')).toBe(true);
      expect(sameSubRes.findings.some((f) => f.code === 'API_CROSS_TENANT_OBJECT_ACCESS')).toBe(false);

      const expiredRes = await runReadOnlyApiAuthorizationChecks({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        unauthenticatedPath: '/api/orders/1',
        ownerResourcePath: '/api/orders/1',
        crossTenantResourcePath: '/api/orders/1',
        ownerBearerToken: tokenA,
        otherTenantBearerToken: tokenExpiredB,
      });
      expect(expiredRes.claimsB.expired).toBe(true);
      expect(expiredRes.findings.some((f) => f.code === 'API_TEST_TOKEN_EXPIRED')).toBe(true);
      expect(expiredRes.findings.some((f) => f.code === 'API_CROSS_TENANT_OBJECT_ACCESS')).toBe(false);
    } finally {
      await site.close();
    }
  });

  it('downgrades 29-byte empty JSON 200 OK responses instead of reporting CRITICAL IDOR, while confirming real non-empty IDOR', async () => {
    const futureExp = Math.floor(Date.now() / 1000) + 3600;
    const tokenA = makeJwt({ sub: 'user-a', email: 'a@example.com', exp: futureExp });
    const tokenB = makeJwt({ sub: 'user-b', email: 'b@example.com', exp: futureExp });

    const site = await startLabSite((req, res) => {
      const u = req.url ?? '/';
      const auth = req.headers.authorization;
      if (u === '/api/empty-list') {
        if (!auth) return res.writeHead(401, { 'content-type': 'application/json' }).end('{"error":"unauth"}');
        return res.writeHead(200, { 'content-type': 'application/json' }).end('{"purchases":[],"total":0}');
      }
      if (u === '/api/real-idor') {
        if (!auth) return res.writeHead(401, { 'content-type': 'application/json' }).end('{"error":"unauth"}');
        return res.writeHead(200, { 'content-type': 'application/json' }).end('{"owner":"user-a","orderId":"ord-99"}');
      }
      res.writeHead(404).end();
    }, 8085);

    try {
      const emptyRes = await runReadOnlyApiAuthorizationChecks({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        unauthenticatedPath: '/api/empty-list',
        ownerResourcePath: '/api/empty-list',
        crossTenantResourcePath: '/api/empty-list',
        ownerBearerToken: tokenA,
        otherTenantBearerToken: tokenB,
      });
      expect(emptyRes.findings.some((f) => f.code === 'API_CROSS_TENANT_EMPTY_OR_GENERIC_RESPONSE')).toBe(true);
      expect(emptyRes.findings.some((f) => f.code === 'API_CROSS_TENANT_OBJECT_ACCESS')).toBe(false);

      const realIdorRes = await runReadOnlyApiAuthorizationChecks({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        unauthenticatedPath: '/api/real-idor',
        ownerResourcePath: '/api/real-idor',
        crossTenantResourcePath: '/api/real-idor',
        ownerBearerToken: tokenA,
        otherTenantBearerToken: tokenB,
      });
      expect(realIdorRes.distinctIdentities).toBe(true);
      const idorFinding = realIdorRes.findings.find((f) => f.code === 'API_CROSS_TENANT_OBJECT_ACCESS');
      expect(idorFinding?.severity).toBe('CRITICAL');
      expect(idorFinding?.confidence).toBe('HIGH');
    } finally {
      await site.close();
    }
  });
});
