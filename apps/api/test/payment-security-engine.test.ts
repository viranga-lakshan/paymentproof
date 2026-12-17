import { describe, expect, it } from 'vitest';
import {
  buildAuthHeadersForIdentity,
  classifyProductionRequest,
  ProductionCircuitBreaker,
  redactSensitiveText,
} from '../src/modules/deep-scan-requests/production-safety-guard';
import {
  buildEvidenceRecord,
  runProductionPaymentSecurityAssessment,
} from '../src/modules/deep-scan-requests/payment-security-engine';
import { runReadOnlyApiAuthorizationChecks } from '../src/modules/deep-scan-requests/api-authz-live';
import { renderAssessmentPdf } from '../src/modules/deep-scan-requests/pdf-report';
import { cookiesModule } from '../src/lib/scan-modules';
import type { ApiAuthzStoredConfig } from '../src/modules/deep-scan-requests/website-config';
import { startLabSite } from './helpers';

describe('authenticated production payment security engine', () => {
  it('blocks mutating requests, side-effect GETs, and unknown routes via ProductionSafetyGuard', () => {
    expect(classifyProductionRequest('/api/orders', 'POST').allowed).toBe(false);
    expect(classifyProductionRequest('/api/orders', 'POST').classification).toBe('BLOCKED_IN_PRODUCTION');
    expect(classifyProductionRequest('/graphql', 'POST', { allowReadOnlyGraphqlPost: true }).allowed).toBe(true);
    expect(classifyProductionRequest('/checkout', 'GET').allowed).toBe(false);
    expect(classifyProductionRequest('/order/cancel?id=1', 'GET').allowed).toBe(false);
    expect(classifyProductionRequest('/api/refund', 'GET').allowed).toBe(false);
    expect(classifyProductionRequest('/api/items?action=delete', 'GET').allowed).toBe(false);
    expect(classifyProductionRequest('/mystery/custom-action', 'GET').classification).toBe('UNKNOWN');
    expect(classifyProductionRequest('/mystery/custom-action', 'GET').allowed).toBe(false);
    expect(
      classifyProductionRequest('/api/orders', 'GET', { purpose: 'authenticated_read_only_resource' }).allowed,
    ).toBe(true);

    const breaker = new ProductionCircuitBreaker(3);
    breaker.recordResponse(502);
    breaker.recordResponse(503);
    expect(breaker.isTripped()).toBe(false);
    breaker.recordResponse(500);
    expect(breaker.isTripped()).toBe(true);
  });

  it('builds Cookie/API-Key/Bearer auth headers and redacts secrets & PII from evidence', () => {
    const cookieCfg: ApiAuthzStoredConfig = {
      authType: 'COOKIE',
      unauthenticatedPath: '/api/me',
      ownerResourcePath: '/api/orders',
      crossTenantResourcePath: '/api/orders',
      endpoints: [],
      ownerBearerToken: 'PHPSESSID=super-secret-session-123',
    };
    expect(buildAuthHeadersForIdentity(cookieCfg, 'A')).toEqual({
      cookie: 'PHPSESSID=super-secret-session-123',
    });

    const apiKeyCfg: ApiAuthzStoredConfig = {
      ...cookieCfg,
      authType: 'API_KEY',
      ownerBearerToken: 'x-client-key: secret_api_key_999',
    };
    expect(buildAuthHeadersForIdentity(apiKeyCfg, 'A')).toEqual({
      'x-client-key': 'secret_api_key_999',
    });

    const redacted = redactSensitiveText(
      'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig12345 user=alice@example.com sk_live_1234567890abcdef',
    );
    expect(redacted.includes('sig12345')).toBe(false);
    expect(redacted.includes('alice@example.com')).toBe(false);
    expect(redacted.includes('1234567890abcdef')).toBe(false);

    const ev = buildEvidenceRecord({
      findingId: 'f1',
      scanId: 's1',
      targetUrl: 'https://shop.example.com',
      endpoint: '/api/orders',
      httpMethod: 'GET',
      sanitizedRequest: 'GET /api/orders Bearer secret_token_xyz',
      sanitizedResponse: '200 OK',
      relevantHeaders: { authorization: 'Bearer secret_token_xyz', 'content-type': 'application/json' },
      bodyExcerpt: 'email=victim@example.com',
      authContext: 'ACCOUNT_A',
      testDescription: 'Read-only order check',
      expectedBehavior: 'Consistent status',
      actualBehavior: 'Mismatch',
      securityImpact: 'Potential unpaid order',
      reproductionSteps: 'GET /api/orders',
      confidence: 'MEDIUM',
      classification: 'POTENTIAL',
    });
    expect(ev.sha256.length).toBe(64);
    expect(ev.relevantHeaders.authorization).toBe('[REDACTED]');
    expect(ev.bodyExcerpt.includes('victim@example.com')).toBe(false);
  });

  it('inspects orders safely in production mode, blocks mutations, and integrates with PDF', async () => {
    let prohibitedHitCount = 0;
    const site = await startLabSite((req, res) => {
      const url = req.url ?? '/';
      if (url.startsWith('/api/checkout') || url.startsWith('/api/webhooks/stripe') || req.method === 'POST') {
        prohibitedHitCount += 1;
        res.writeHead(500).end('Should never be called');
        return;
      }
      if (url === '/api/orders') {
        if (req.headers.cookie === 'session=acct-a-cookie-secret') {
          res.writeHead(200, { 'content-type': 'application/json' }).end(
            JSON.stringify({
              orders: [{ id: 'ord_1', orderStatus: 'FULFILLED', paymentStatus: 'UNPAID', total: 100 }],
            }),
          );
          return;
        }
        res.writeHead(401, { 'content-type': 'application/json' }).end(JSON.stringify({ error: 'Unauthorized' }));
        return;
      }
      res.writeHead(404).end('Not found');
    }, 8080);

    try {
      const authConfig: ApiAuthzStoredConfig = {
        authType: 'COOKIE',
        unauthenticatedPath: '/api/orders',
        ownerResourcePath: '/api/orders',
        crossTenantResourcePath: '/api/orders',
        endpoints: ['/api/orders', '/api/checkout', '/api/webhooks/stripe'],
        ownerBearerToken: 'session=acct-a-cookie-secret',
      };

      const res = await runProductionPaymentSecurityAssessment({
        scanId: 'scan-test-1',
        targetUrl: site.url,
        policy: { allowedHostPatterns: ['127.0.0.1'], allowPrivateNetworks: true },
        passiveModules: [
          {
            module: 'WEBSITE_CRAWL',
            title: 'Crawl',
            status: 'COMPLETED',
            score: 80,
            summary: 'ok',
            findings: [],
            data: {
              scriptSnippet:
                'https://js.stripe.com/v3/ https://www.paypal.com/sdk/js const totalAmount = qty * price; const paymentStatus = "paid";',
            },
          } as never,
        ],
        discoveredEndpoints: ['/api/orders', '/api/checkout', '/api/webhooks/stripe'],
        authConfig,
      });

      expect(prohibitedHitCount).toBe(0);
      expect(res.providersDetected).toEqual(['Stripe', 'PayPal']);
      expect(res.paymentFlowMap.length).toBe(8);
      expect(res.findings.some((f) => f.code === 'PAYMENT_ORDER_STATUS_INCONSISTENCY')).toBe(true);
      expect(res.findings.some((f) => f.code === 'PAYMENT_CLIENT_SIDE_PRICE_INDICATOR')).toBe(true);
      expect(res.findings.some((f) => f.code === 'PAYMENT_CLIENT_STATUS_INDICATOR')).toBe(true);
      expect(res.findings.every((f) => f.classification !== 'CONFIRMED')).toBe(true);
      expect(res.findings.every((f) => f.evidenceRecord.sha256.length === 64)).toBe(true);

      const singleAccountApi = await runReadOnlyApiAuthorizationChecks({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        unauthenticatedPath: '/api/orders',
        ownerResourcePath: '/api/orders',
        crossTenantResourcePath: '/api/orders',
        authConfig,
      });
      expect(singleAccountApi.requestsSent).toBe(2);
      expect(singleAccountApi.findings.length).toBe(0);

      const pdf = renderAssessmentPdf({
        title: 'Test Payment Assessment',
        generatedAt: new Date(),
        requestId: 'req-1',
        runId: 'run-1',
        host: '127.0.0.1',
        status: 'COMPLETED',
        summary: res.summary,
        scopeNote: res.limitationsNote,
        paymentAssessment: res,
        findings: res.findings,
      });
      const pdfText = pdf.bytes.toString('ascii');
      expect(pdfText.includes('PAYMENT & E-COMMERCE SECURITY ASSESSMENT')).toBe(true);
      expect(pdfText.includes('Stripe, PayPal')).toBe(true);
      expect(pdfText.includes('Evidence SHA-256:')).toBe(true);
      expect(pdfText.includes('acct-a-cookie-secret')).toBe(false);

      // Verify DETECTION_INCOMPLETE when /v1/payment-routing/sources is present without explicit SDK
      const routingOnly = await runProductionPaymentSecurityAssessment({
        scanId: 'scan-routing-only',
        targetUrl: site.url,
        policy: { allowedHostPatterns: ['127.0.0.1'], allowPrivateNetworks: true },
        discoveredEndpoints: ['/v1/payment-routing/sources'],
      });
      expect(routingOnly.providerDetectionStatus).toBe('DETECTION_INCOMPLETE');
      expect(routingOnly.paymentRoutingEndpoints).toContain('/v1/payment-routing/sources');

      // Verify cookie false-positive grouping (analytics/utm grouped, session flagged separately)
      const cookieMod = cookiesModule(
        {
          'set-cookie': [
            'q_utm_source=[REDACTED]; Path=/',
            'user_functional_consent=[REDACTED]; Path=/',
            'session_id=[REDACTED]; Path=/',
          ],
        },
        true,
      );
      const cookieCodes = cookieMod.findings.map((f) => f.code);
      expect(cookieCodes).toContain('COOKIE_MISSING_HTTPONLY');
      expect(cookieCodes).toContain('COOKIE_NON_SESSION_MISSING_HTTPONLY');
      expect(cookieCodes).toContain('COOKIE_NON_SESSION_MISSING_SECURE');
      expect(cookieMod.findings.filter((f) => f.code === 'COOKIE_MISSING_HTTPONLY').length).toBe(1);
    } finally {
      await site.close();
    }
  });
});
