import { prisma } from '@paymentproof/database';
import { sha256Hex } from '@paymentproof/security-utils';
import { describe, expect, it } from 'vitest';
import { deduplicateFindings, runAdvancedApiAndGraphqlAssessment } from '../src/modules/deep-scan-requests/api-graphql-engine';
import { startDeepScanWorker } from '../src/modules/deep-scan-requests/worker';
import { call, createApprovedScanRequest, enableMfa, signupWithOrg, startLabSite } from './helpers';

describe('advanced automated REST API & GraphQL security engine', () => {
  it('discovers OpenAPI, REST endpoints, CORS, BOPLA, input validation, and GraphQL schema/error/batch issues automatically', async () => {
    const site = await startLabSite((req, res) => {
      const u = req.url ?? '/';
      const origin = req.headers.origin;
      const corsHeaders = origin
        ? { 'access-control-allow-origin': origin, 'access-control-allow-credentials': 'true' }
        : {};

      if (u === '/openapi.json') {
        res.writeHead(200, { 'content-type': 'application/json', ...corsHeaders });
        return res.end(JSON.stringify({
          openapi: '3.0.1',
          paths: {
            '/api/v1/users': { get: { deprecated: true } },
            '/api/v2/orders': { get: {} },
          },
        }));
      }
      if (u === '/api/v1/users') {
        res.writeHead(200, { 'content-type': 'application/json', ...corsHeaders });
        return res.end(JSON.stringify([{ id: 1, email: 'a@example.test', passwordHash: 'secret-hash-value', apiKey: 'sk_test_123' }]));
      }
      if (u.startsWith('/api/v2/orders')) {
        if (u.includes('invalid_type_abc')) {
          res.writeHead(500, { 'content-type': 'application/json' });
          return res.end(JSON.stringify({ error: 'SQLSTATE[42P01]: syntax error at or near invalid_type_abc' }));
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ items: [] }));
      }
      if (u === '/graphql' && req.method === 'POST') {
        const chunks: Buffer[] = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          const bodyText = Buffer.concat(chunks).toString('utf8');
          if (bodyText.startsWith('[')) {
            res.writeHead(200, { 'content-type': 'application/json' });
            return res.end(JSON.stringify([{ data: { a1: 'Query', a2: 'Query' } }, { data: { b1: 'Query' } }]));
          }
          if (bodyText.includes('__schema')) {
            res.writeHead(200, { 'content-type': 'application/json' });
            return res.end(JSON.stringify({
              data: {
                __schema: {
                  queryType: { name: 'Query' },
                  mutationType: { name: 'Mutation' },
                  types: [
                    { name: 'Query', fields: [{ name: 'users', isDeprecated: false }] },
                    { name: 'Mutation', fields: [{ name: 'deleteUser', isDeprecated: true }] },
                    { name: 'User', fields: [{ name: 'id', isDeprecated: false }, { name: 'passwordHash', isDeprecated: false }] },
                  ],
                },
              },
            }));
          }
          if (bodyText.includes('__nonExistentSecurityProbeField')) {
            res.writeHead(400, { 'content-type': 'application/json' });
            return res.end(JSON.stringify({
              errors: [{ message: 'Cannot query field "__nonExistentSecurityProbeField". Did you mean "users"?', extensions: { exception: { stacktrace: ['at Object.resolve (C:\\app\\resolver.ts:12)'] } } }],
            }));
          }
          res.writeHead(200, { 'content-type': 'application/json' });
          return res.end(JSON.stringify({ data: { __typename: 'Query' } }));
        });
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><body>Storefront</body></html>');
    }, 8443);

    try {
      const res = await runAdvancedApiAndGraphqlAssessment({
        targetUrl: site.url,
        policy: { allowedHostPatterns: ['127.0.0.1'], allowPrivateNetworks: true },
      });

      expect(res.discoveryStats.openApiSpecsFound).toBe(1);
      expect(res.discoveryStats.restEndpoints).toBeGreaterThanOrEqual(2);
      expect(res.discoveryStats.graphqlEndpoints).toBe(1);
      expect(res.discoveryStats.deprecatedVersionsFound).toBeGreaterThanOrEqual(1);

      const codes = new Set(res.findings.map((f) => f.code));
      expect(codes.has('API_OPENAPI_SPEC_EXPOSED')).toBe(true);
      expect(codes.has('API_MULTIPLE_OR_DEPRECATED_VERSIONS')).toBe(true);
      expect(codes.has('API_PERMISSIVE_CORS_CREDENTIALS')).toBe(true);
      expect(codes.has('API_BOPLA_SENSITIVE_PROPERTIES_EXPOSED')).toBe(true);
      expect(codes.has('API_UNAUTHENTICATED_SENSITIVE_ENDPOINT')).toBe(true);
      expect(codes.has('API_IMPROPER_INPUT_VALIDATION_OR_ERROR_LEAK')).toBe(true);
      expect(codes.has('GRAPHQL_INTROSPECTION_ENABLED')).toBe(true);
      expect(codes.has('GRAPHQL_FIELD_SUGGESTIONS_ENABLED')).toBe(true);
      expect(codes.has('GRAPHQL_ERROR_STACKTRACE_DISCLOSURE')).toBe(true);
      expect(codes.has('GRAPHQL_BATCHING_ENABLED')).toBe(true);

      // Values must never leak into findings.
      const serialized = JSON.stringify(res);
      expect(serialized).not.toContain('secret-hash-value');
      expect(serialized).not.toContain('sk_test_123');
    } finally {
      await site.close();
    }
  });

  it('enforces SSRF/scope rules and deduplicates repeated passive findings', async () => {
    await expect(
      runAdvancedApiAndGraphqlAssessment({
        targetUrl: 'http://169.254.169.254/latest/meta-data/',
        policy: { allowedHostPatterns: ['example.com'], allowPrivateNetworks: false },
      }),
    ).resolves.toMatchObject({ discoveryStats: { totalEndpoints: 0 } });

    const deduped = deduplicateFindings([
      { code: 'DOM_XSS_SINK_INDICATOR', title: 'DOM sink', severity: 'LOW', confidence: 'MEDIUM', evidence: {} },
      { code: 'DOM_XSS_SINK_INDICATOR', title: 'DOM sink', severity: 'LOW', confidence: 'MEDIUM', evidence: {} },
      { code: 'API_BOPLA_SENSITIVE_PROPERTIES_EXPOSED', title: 'BOPLA', endpoint: '/api/a', severity: 'HIGH', confidence: 'HIGH', evidence: {} },
      { code: 'API_BOPLA_SENSITIVE_PROPERTIES_EXPOSED', title: 'BOPLA', endpoint: '/api/b', severity: 'HIGH', confidence: 'HIGH', evidence: {} },
    ]);
    expect(deduped).toHaveLength(3);
    expect(deduped[0]?.occurrenceCount).toBe(2);
  });

  it('integrates automatically into orchestrated scans, enforces tenant isolation, and renders PDF section', async () => {
    const admin = await signupWithOrg('Org A API GraphQL');
    const otherTenant = await signupWithOrg('Org B Isolated');
    await enableMfa(admin);
    await prisma.user.update({ where: { id: admin.userId! }, data: { platformRole: 'SUPER_ADMIN' } });

    const site = await startLabSite((req, res) => {
      if (req.url === '/openapi.json') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ openapi: '3.0.0', paths: { '/api/orders': { get: {} } } }));
      }
      if (req.url === '/api/orders') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ orders: [] }));
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      return res.end('<html><head><title>App</title></head><body>ok</body></html>');
    }, 8443);

    try {
      const reqRecord = await createApprovedScanRequest(admin, {
        websiteUrl: site.url,
        approvedModules: ['PASSIVE_WEBSITE_SCAN'],
      });
      const queued = await call(admin, 'post', `/api/v1/deep-scan-requests/admin/${reqRecord.id}/start-orchestration`, {}).expect(202);
      const stop = startDeepScanWorker();
      try {
        let finished: { status: string; results?: { moduleStatuses?: Array<{ module: string; status: string }>; apiGraphqlAssessment?: { inventory?: Array<{ endpoint: string }> } } } | undefined;
        const deadline = Date.now() + 15_000;
        while (Date.now() < deadline) {
          const runs = await call(admin, 'get', `/api/v1/deep-scan-requests/${reqRecord.id}/runs`).expect(200);
          const match = runs.body.items.find((r: { id: string }) => r.id === queued.body.run.id);
          if (match?.status === 'COMPLETED' || match?.status === 'FAILED') {
            finished = match;
            break;
          }
          await new Promise((r) => setTimeout(r, 100));
        }
        expect(finished?.status).toBe('COMPLETED');
        expect(finished?.results?.moduleStatuses?.find((m) => m.module === 'API_GRAPHQL_DISCOVERY_AND_AUDIT')?.status).toBe('COMPLETED');
        // The discovered inventory that the PDF report draws its "REST & API
        // Inventory" section from; checked here at the JSON level, since the
        // PDF itself is now a real compressed document (see pdf-report.ts) and
        // its exact section content is covered directly in pdf-report.test.ts.
        expect(finished?.results?.apiGraphqlAssessment?.inventory?.some((ep) => ep.endpoint.includes('/api/orders'))).toBe(true);

        // Multi-tenant isolation: Org B cannot read Org A's run or PDF.
        await call(otherTenant, 'get', `/api/v1/deep-scan-requests/${reqRecord.id}/runs`).expect(404);
        await call(otherTenant, 'get', `/api/v1/deep-scan-requests/runs/${queued.body.run.id}/report.pdf`).expect(404);

        // Confirm the PDF route itself serves a valid, correctly-hashed document for this run.
        const pdfRes = await call(admin, 'get', `/api/v1/deep-scan-requests/runs/${queued.body.run.id}/report.pdf`).expect(200);
        expect(pdfRes.headers['content-type']).toContain('application/pdf');
        const pdfBytes: Buffer = Buffer.isBuffer(pdfRes.body) ? pdfRes.body : Buffer.from(String(pdfRes.text ?? ''), 'binary');
        expect(pdfBytes.subarray(0, 5).toString('ascii')).toBe('%PDF-');
        expect(pdfBytes.length).toBeGreaterThan(2_000);
        expect(pdfRes.headers['x-report-sha256']).toBe(sha256Hex(pdfBytes));
      } finally {
        await stop();
      }
    } finally {
      await site.close();
    }
  }, 45_000);
});
