import { describe, expect, it } from 'vitest';
import { performSessionLogin, refreshSessionLoginCredentials } from '../src/modules/deep-scan-requests/session-login';
import type { ApiAuthzStoredConfig } from '../src/modules/deep-scan-requests/website-config';
import { buildAuthHeadersForIdentity } from '../src/modules/deep-scan-requests/production-safety-guard';
import { startLabSite } from './helpers';

function baseConfig(overrides: Partial<ApiAuthzStoredConfig> = {}): ApiAuthzStoredConfig {
  return {
    authType: 'SESSION_LOGIN',
    unauthenticatedPath: '/api/me',
    ownerResourcePath: '/api/me',
    crossTenantResourcePath: '/api/me',
    endpoints: [],
    loginPath: '/api/auth/login',
    ...overrides,
  };
}

describe('generic session-login auto sign-in (works for any site, not just one hardcoded shape)', () => {
  it('extracts a bearer token from a JSON body at a configured dot-path', async () => {
    const site = await startLabSite((req, res) => {
      if (req.url === '/api/auth/login' && req.method === 'POST') {
        return res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ data: { accessToken: 'fresh-jwt-token-abc' } }));
      }
      res.writeHead(404).end();
    });
    try {
      const result = await performSessionLogin({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        email: 'tester@example.test',
        password: 'correct-horse',
        authConfig: baseConfig({ loginTokenJsonPath: 'data.accessToken' }),
      });
      expect(result.success).toBe(true);
      expect(result.token).toBe('fresh-jwt-token-abc');
    } finally {
      await site.close();
    }
  });

  it('falls back to common field names when no token path is configured', async () => {
    const site = await startLabSite((req, res) => {
      if (req.url === '/api/auth/login' && req.method === 'POST') {
        return res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ accessToken: 'default-shape-token' }));
      }
      res.writeHead(404).end();
    });
    try {
      const result = await performSessionLogin({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        email: 'tester@example.test',
        password: 'correct-horse',
        authConfig: baseConfig(),
      });
      expect(result.success).toBe(true);
      expect(result.token).toBe('default-shape-token');
    } finally {
      await site.close();
    }
  });

  it('extracts a token from a response header when configured, and sends custom login fields', async () => {
    const site = await startLabSite((req, res) => {
      if (req.url === '/login' && req.method === 'POST') {
        let raw = '';
        req.on('data', (c) => (raw += c));
        req.on('end', () => {
          const parsed = JSON.parse(raw) as Record<string, unknown>;
          if (parsed.user_email !== 'tester@example.test' || parsed.client_id !== 'web') {
            return res.writeHead(400).end();
          }
          res.writeHead(200, { 'content-type': 'application/json', 'x-auth-token': 'header-delivered-token' }).end('{}');
        });
        return;
      }
      res.writeHead(404).end();
    });
    try {
      const result = await performSessionLogin({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        email: 'tester@example.test',
        password: 'correct-horse',
        authConfig: baseConfig({
          loginPath: '/login',
          loginEmailField: 'user_email',
          loginTokenHeaderName: 'x-auth-token',
          loginExtraFields: { client_id: 'web' },
        }),
      });
      expect(result.success).toBe(true);
      expect(result.token).toBe('header-delivered-token');
    } finally {
      await site.close();
    }
  });

  it('captures a Set-Cookie session when no token field is present', async () => {
    const site = await startLabSite((req, res) => {
      if (req.url === '/api/auth/login' && req.method === 'POST') {
        return res.writeHead(200, { 'content-type': 'application/json', 'set-cookie': 'session=abc123; HttpOnly' }).end('{}');
      }
      res.writeHead(404).end();
    });
    try {
      const result = await performSessionLogin({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        email: 'tester@example.test',
        password: 'correct-horse',
        authConfig: baseConfig(),
      });
      expect(result.success).toBe(true);
      expect(result.cookie).toContain('session=abc123');
    } finally {
      await site.close();
    }
  });

  it('fails cleanly on a non-2xx login response and never throws', async () => {
    const site = await startLabSite((req, res) => {
      if (req.url === '/api/auth/login' && req.method === 'POST') {
        return res.writeHead(401, { 'content-type': 'application/json' }).end(JSON.stringify({ error: 'invalid credentials' }));
      }
      res.writeHead(404).end();
    });
    try {
      const result = await performSessionLogin({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        email: 'tester@example.test',
        password: 'wrong',
        authConfig: baseConfig(),
      });
      expect(result.success).toBe(false);
      expect(result.status).toBe(401);
    } finally {
      await site.close();
    }
  });

  it('refuses a login path that overlaps payment/checkout keywords even though the purpose is login', async () => {
    const site = await startLabSite((_req, res) => res.writeHead(200).end('{}'));
    try {
      const result = await performSessionLogin({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        email: 'tester@example.test',
        password: 'correct-horse',
        authConfig: baseConfig({ loginPath: '/api/checkout/login' }),
      });
      expect(result.success).toBe(false);
      expect(result.error).toMatch(/blocked|payment|checkout/i);
    } finally {
      await site.close();
    }
  });

  it('refuses a login host outside the approved testing scope', async () => {
    const result = await performSessionLogin({
      baseUrl: 'https://approved.example.test',
      approvedScope: ['approved.example.test'],
      email: 'tester@example.test',
      password: 'correct-horse',
      authConfig: baseConfig({ loginPath: 'https://attacker.example.test/api/auth/login' }),
    });
    expect(result.success).toBe(false);
    expect(result.error).toMatch(/outside the approved testing scope/i);
  });

  it('returns unchanged when authType is not SESSION_LOGIN or no login path is configured', async () => {
    const r1 = await refreshSessionLoginCredentials({
      baseUrl: 'https://shop.example.test',
      approvedScope: ['shop.example.test'],
      authConfig: { authType: 'BEARER', unauthenticatedPath: '/api/me', ownerResourcePath: '/api/me', crossTenantResourcePath: '/api/me', endpoints: [] },
    });
    expect(r1.changed).toBe(false);

    const r2 = await refreshSessionLoginCredentials({
      baseUrl: 'https://shop.example.test',
      approvedScope: ['shop.example.test'],
      authConfig: baseConfig({ loginPath: undefined }),
    });
    expect(r2.changed).toBe(false);
  });

  it('refreshes both Account A and Account B tokens end to end for a real login flow', async () => {
    const site = await startLabSite((req, res) => {
      if (req.url === '/api/auth/login' && req.method === 'POST') {
        let raw = '';
        req.on('data', (c) => (raw += c));
        req.on('end', () => {
          const parsed = JSON.parse(raw) as { email?: string };
          const token = parsed.email === 'owner@example.test' ? 'token-for-owner' : 'token-for-other';
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ token }));
        });
        return;
      }
      res.writeHead(404).end();
    });
    try {
      const refreshed = await refreshSessionLoginCredentials({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        authConfig: baseConfig({
          accountAEmail: 'owner@example.test',
          accountAPassword: 'pw-a',
          accountBEmail: 'other@example.test',
          accountBPassword: 'pw-b',
        }),
      });
      expect(refreshed.changed).toBe(true);
      expect(refreshed.config.ownerBearerToken).toBe('token-for-owner');
      expect(refreshed.config.otherTenantBearerToken).toBe('token-for-other');
      expect(refreshed.accountA?.success).toBe(true);
      expect(refreshed.accountB?.success).toBe(true);
    } finally {
      await site.close();
    }
  });
  it('replays a discovered login body template with custom headers and nested fields, and uses the token as a Bearer header', async () => {
    let seen: { target?: string; body?: Record<string, any> } = {};
    const site = await startLabSite((req, res) => {
      if (req.url === '/' && req.method === 'POST') {
        let raw = '';
        req.on('data', (c) => (raw += c));
        req.on('end', () => {
          seen = { target: String(req.headers['x-amz-target']), body: JSON.parse(raw) };
          res.writeHead(200, { 'content-type': 'application/x-amz-json-1.1' }).end(JSON.stringify({ AuthenticationResult: { AccessToken: 'access-token-aaaaaaaaaaaa', IdToken: 'id-token-bbbbbbbbbbbbbbbb' } }));
        });
        return;
      }
      res.writeHead(404).end();
    });
    try {
      const authConfig = baseConfig({
        loginPath: '/',
        loginHeaders: { 'content-type': 'application/x-amz-json-1.1', 'x-amz-target': 'Svc.InitiateAuth' },
        loginBodyTemplate: JSON.stringify({ AuthFlow: 'USER_PASSWORD_AUTH', AuthParameters: { USERNAME: '{{email}}', PASSWORD: '{{password}}' }, ClientId: 'abc123' }),
        loginTokenJsonPath: 'AuthenticationResult.IdToken',
        loginTokenUse: 'bearer',
      });
      const result = await performSessionLogin({ baseUrl: site.url, approvedScope: ['127.0.0.1'], email: 'tester@example.test', password: 'p"w\\d!', authConfig });
      expect(result.success).toBe(true);
      expect(result.token).toBe('id-token-bbbbbbbbbbbbbbbb');
      expect(seen.target).toBe('Svc.InitiateAuth');
      expect(seen.body?.AuthParameters).toEqual({ USERNAME: 'tester@example.test', PASSWORD: 'p"w\\d!' });
      expect(seen.body?.ClientId).toBe('abc123');
      expect(buildAuthHeadersForIdentity({ ...authConfig, ownerBearerToken: result.token }, 'A').authorization).toBe('Bearer id-token-bbbbbbbbbbbbbbbb');
      expect(buildAuthHeadersForIdentity({ ...authConfig, loginTokenUse: undefined, ownerBearerToken: result.token }, 'A').cookie).toBe('session=id-token-bbbbbbbbbbbbbbbb');
    } finally {
      await site.close();
    }
  });
});
