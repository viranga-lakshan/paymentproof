import { describe, expect, it } from 'vitest';
import { enumerateTokenCapabilities } from '../src/modules/deep-scan-requests/api-authz-live';
import type { ApiAuthzStoredConfig } from '../src/modules/deep-scan-requests/website-config';
import { startLabSite } from './helpers';

describe('token/API capability enumeration', () => {
  it('maps what a token can reach and flags sensitive endpoints reachable with no token', async () => {
    const authed = (req: { headers: Record<string, unknown> }) => req.headers.cookie === 'session=acct-secret';
    const json = (res: { writeHead: (s: number, h: Record<string, string>) => { end: (b: string) => void } }, status: number, body: unknown) =>
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));

    const site = await startLabSite((req, res) => {
      const url = (req.url ?? '/').split('?')[0];
      // Sensitive + reachable WITHOUT auth → broken authentication (HIGH confirmed).
      if (url === '/api/orders') return json(res as never, 200, { orders: [{ id: 'o1', total: 50 }] });
      // Sensitive, reachable only WITH the token.
      if (url === '/api/invoices') return authed(req as never)
        ? json(res as never, 200, { invoices: [{ id: 'i1', amount: 50 }] })
        : res.writeHead(401, { 'content-type': 'application/json' }).end(JSON.stringify({ error: 'unauthorized' }));
      if (url === '/api/profile') return authed(req as never)
        ? json(res as never, 200, { email: 'user@example.test', name: 'Test' })
        : res.writeHead(401, { 'content-type': 'application/json' }).end(JSON.stringify({ error: 'unauthorized' }));
      // Non-sensitive public info.
      if (url === '/api/public-info') return json(res as never, 200, { version: '1.0' });
      res.writeHead(404, { 'content-type': 'application/json' }).end(JSON.stringify({ error: 'not found' }));
    });

    try {
      const authConfig: ApiAuthzStoredConfig = {
        authType: 'COOKIE',
        unauthenticatedPath: '/api/orders',
        ownerResourcePath: '/api/invoices',
        crossTenantResourcePath: '/api/invoices',
        endpoints: [],
        ownerBearerToken: 'session=acct-secret',
      };

      const res = await enumerateTokenCapabilities({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        discoveredEndpoints: ['/api/orders', '/api/invoices', '/api/profile', '/api/public-info'],
        authConfig,
      });

      // orders, invoices, profile reachable with token (public-info reachable too but non-sensitive)
      const reachable = res.capabilities.filter((c) => c.withTokenReachable).map((c) => c.path);
      expect(reachable).toContain('/api/orders');
      expect(reachable).toContain('/api/invoices');
      expect(reachable).toContain('/api/profile');

      // Broken auth: /api/orders reachable with NO token
      const unauthFinding = res.findings.find((f) => f.code === 'API_UNAUTHENTICATED_SENSITIVE_ENDPOINT');
      expect(unauthFinding).toBeDefined();
      expect(unauthFinding!.endpoint).toBe('/api/orders');
      expect(unauthFinding!.classification).toBe('CONFIRMED');

      // Broad token read summary present (3 sensitive endpoints)
      const broad = res.findings.find((f) => f.code === 'API_TOKEN_BROAD_SENSITIVE_READ');
      expect(broad).toBeDefined();

      // /api/invoices must NOT be reachable without the token
      const invoices = res.capabilities.find((c) => c.path === '/api/invoices');
      expect(invoices!.withoutTokenReachable).toBe(false);
    } finally {
      await site.close();
    }
  }, 25_000);
});
