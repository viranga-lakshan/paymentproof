import { describe, expect, it } from 'vitest';
import { runGraphqlAuthorizationChecks } from '../src/modules/deep-scan-requests/graphql-authz-tests';
import { startLabSite } from './helpers';
import type { ApiAuthzStoredConfig } from '../src/modules/deep-scan-requests/website-config';

function baseConfig(overrides: Partial<ApiAuthzStoredConfig> = {}): ApiAuthzStoredConfig {
  return {
    authType: 'BEARER',
    unauthenticatedPath: '/graphql',
    ownerResourcePath: '/graphql',
    crossTenantResourcePath: '/graphql',
    endpoints: [],
    ownerBearerToken: 'token-a',
    otherTenantBearerToken: 'token-b',
    graphqlCrossTenantOperation: 'query { order(id: "b-order") { id total } }',
    graphqlAdminOperation: 'query { adminUserList { id email } }',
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

describe('GraphQL authorization-boundary tests', () => {
  it('confirms cross-tenant BOLA and BFLA on a vulnerable backend that ignores the bearer token', async () => {
    const site = await startLabSite(async (req, res) => {
      if (req.url !== '/graphql' || req.method !== 'POST') { res.writeHead(404).end(); return; }
      const body = await readJsonBody(req);
      const query = String(body.query ?? '');
      if (query.includes('order(')) {
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ data: { order: { id: 'b-order', total: 42 } } }));
        return;
      }
      if (query.includes('adminUserList')) {
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ data: { adminUserList: [{ id: 1, email: 'admin@example.invalid' }] } }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ data: { __typename: 'Query' } }));
    });
    try {
      const result = await runGraphqlAuthorizationChecks({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        graphqlEndpointPath: '/graphql',
        authConfig: baseConfig(),
        mutatingAuthzTestsAuthorized: false,
      });
      const bola = result.findings.find((f) => f.code === 'GRAPHQL_CROSS_TENANT_OBJECT_ACCESS');
      expect(bola).toBeDefined();
      expect(bola?.classification).toBe('CONFIRMED');
      const bfla = result.findings.find((f) => f.code === 'GRAPHQL_BFLA_CONFIRMED');
      expect(bfla).toBeDefined();
      expect(bfla?.classification).toBe('CONFIRMED');
    } finally {
      await site.close();
    }
  });

  it('does not confirm when the backend returns null data (authorization enforced)', async () => {
    const site = await startLabSite(async (req, res) => {
      if (req.url !== '/graphql' || req.method !== 'POST') { res.writeHead(404).end(); return; }
      res.writeHead(200, { 'content-type': 'application/json' }).end(
        JSON.stringify({ data: { order: null, adminUserList: null }, errors: [{ message: 'Forbidden' }] }),
      );
    });
    try {
      const result = await runGraphqlAuthorizationChecks({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        graphqlEndpointPath: '/graphql',
        authConfig: baseConfig(),
        mutatingAuthzTestsAuthorized: false,
      });
      expect(result.findings.find((f) => f.code === 'GRAPHQL_CROSS_TENANT_OBJECT_ACCESS')).toBeUndefined();
      expect(result.findings.find((f) => f.code === 'GRAPHQL_BFLA_CONFIRMED')).toBeUndefined();
    } finally {
      await site.close();
    }
  });

  it('skips a mutation-flagged operation when mutatingAuthzTestsAuthorized is false and sends nothing for it', async () => {
    let requestCount = 0;
    const site = await startLabSite(async (req, res) => {
      requestCount += 1;
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ data: { order: { id: 'b-order' } } }));
    });
    try {
      const result = await runGraphqlAuthorizationChecks({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        graphqlEndpointPath: '/graphql',
        authConfig: baseConfig({
          graphqlCrossTenantOperation: 'mutation { updateOrder(id: "b-order", total: 0) { id } }',
          graphqlCrossTenantOperationIsMutation: true,
          graphqlAdminOperation: undefined,
        }),
        mutatingAuthzTestsAuthorized: false,
      });
      expect(requestCount).toBe(0);
      expect(result.requestsSent).toBe(0);
      expect(result.findings.some((f) => f.code === 'GRAPHQL_MUTATING_CHECK_NOT_AUTHORIZED')).toBe(true);
    } finally {
      await site.close();
    }
  });

  it('reports configuration-missing findings and sends nothing when no operations are configured', async () => {
    const result = await runGraphqlAuthorizationChecks({
      baseUrl: 'https://example.invalid',
      approvedScope: ['example.invalid'],
      graphqlEndpointPath: '/graphql',
      authConfig: baseConfig({ graphqlCrossTenantOperation: undefined, graphqlAdminOperation: undefined }),
      mutatingAuthzTestsAuthorized: false,
    });
    expect(result.requestsSent).toBe(0);
    expect(result.findings.filter((f) => f.code === 'GRAPHQL_AUTHZ_OPERATION_MISSING')).toHaveLength(2);
  });
});
