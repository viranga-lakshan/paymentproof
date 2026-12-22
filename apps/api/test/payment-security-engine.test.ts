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
  type EvidenceRecord,
} from '../src/modules/deep-scan-requests/payment-security-engine';
import { runReadOnlyApiAuthorizationChecks } from '../src/modules/deep-scan-requests/api-authz-live';
import { runAutomatedBrowserAssessment, type SanitizedHarEntry } from '../src/modules/deep-scan-requests/browser-engine';
import { buildReportHtml } from '../src/modules/deep-scan-requests/pdf-report';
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
      testEnvironment: 'PRODUCTION',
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

      const html = buildReportHtml({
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
      expect(html.includes('Payment &amp; Price Integrity Assessment')).toBe(true);
      expect(html.includes('Stripe, PayPal')).toBe(true);
      expect(html.includes('Evidence SHA-256')).toBe(true);
      expect(html.includes('acct-a-cookie-secret')).toBe(false);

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

  it('derives price-validation, cart-integrity, order-integrity, and idempotency findings from captured HAR evidence', async () => {
    const harEvidence: SanitizedHarEntry[] = [
      // Attempted (blocked) checkout POST carrying a client-submitted price field.
      {
        url: '/api/checkout',
        method: 'POST',
        resourceType: 'fetch',
        contentType: '',
        durationMs: 0,
        sanitizedRequestHeaders: {},
        sanitizedResponseHeaders: {},
        responseExcerpt: '',
        blockedByGuard: true,
        blockReason: 'HTTP POST is blocked in production-safe mode to prevent state or financial changes.',
        sanitizedRequestBody: JSON.stringify({ unitPrice: 1, quantity: 1 }),
        requestBodyCaptured: true,
        responseBodyCaptured: false,
        bodyTruncated: false,
        redactionApplied: true,
      },
      // Genuinely observed cart response with a subtotal, currency, and quantity problem.
      {
        url: '/api/cart',
        method: 'GET',
        resourceType: 'fetch',
        status: 200,
        contentType: 'application/json',
        durationMs: 5,
        sanitizedRequestHeaders: {},
        sanitizedResponseHeaders: {},
        responseExcerpt: '',
        sanitizedRequestBody: undefined,
        sanitizedResponseBody: JSON.stringify({
          items: [
            { sku: 'a', unitPrice: 10, quantity: 2, currency: 'USD' },
            { sku: 'b', unitPrice: 5, quantity: -1, currency: 'EUR' },
          ],
          subtotal: 999,
          currency: 'USD',
        }),
        requestBodyCaptured: false,
        responseBodyCaptured: true,
        bodyTruncated: false,
        redactionApplied: true,
      },
      // Same shape, but flagged truncated: must be skipped by the cart-integrity check.
      {
        url: '/api/cart?variant=2',
        method: 'GET',
        resourceType: 'fetch',
        status: 200,
        contentType: 'application/json',
        durationMs: 5,
        sanitizedRequestHeaders: {},
        sanitizedResponseHeaders: {},
        responseExcerpt: '',
        sanitizedResponseBody: JSON.stringify({ items: [{ sku: 'a', unitPrice: 10, quantity: 2 }], subtotal: 999 }),
        requestBodyCaptured: false,
        responseBodyCaptured: true,
        bodyTruncated: true,
        redactionApplied: true,
      },
      // Order read showing a status + amount inconsistency.
      {
        url: '/api/orders/order-1',
        method: 'GET',
        resourceType: 'fetch',
        status: 200,
        contentType: 'application/json',
        durationMs: 5,
        sanitizedRequestHeaders: {},
        sanitizedResponseHeaders: {},
        responseExcerpt: '',
        sanitizedResponseBody: JSON.stringify({ orderStatus: 'FULFILLED', paymentStatus: 'UNPAID', total: 100, paymentAmount: 40 }),
        requestBodyCaptured: false,
        responseBodyCaptured: true,
        bodyTruncated: false,
        redactionApplied: true,
      },
      // Payment confirmation response exposing an idempotency/event-id field.
      {
        url: '/api/payments/confirm',
        method: 'GET',
        resourceType: 'fetch',
        status: 200,
        contentType: 'application/json',
        durationMs: 5,
        sanitizedRequestHeaders: {},
        sanitizedResponseHeaders: {},
        responseExcerpt: '',
        sanitizedResponseBody: JSON.stringify({ eventId: 'evt_123', status: 'ok' }),
        requestBodyCaptured: false,
        responseBodyCaptured: true,
        bodyTruncated: false,
        redactionApplied: true,
      },
    ];

    const res = await runProductionPaymentSecurityAssessment({
      scanId: 'scan-har-evidence',
      targetUrl: 'https://shop.example.com',
      policy: { allowedHostPatterns: ['shop.example.com'], allowPrivateNetworks: false },
      harEvidence,
    });

    expect(res.testEnvironment).toBe('PRODUCTION');

    const byCode = (code: string) => res.findings.filter((f) => f.code === code);
    expect(byCode('PAYMENT_CLIENT_SUBMITTED_PRICE_FIELD').length).toBe(1);
    expect(String(byCode('PAYMENT_CLIENT_SUBMITTED_PRICE_FIELD')[0]!.description)).toContain('blocked by ProductionSafetyGuard');

    expect(byCode('PAYMENT_CART_SUBTOTAL_MISMATCH').length).toBe(1);
    expect(byCode('PAYMENT_CART_CURRENCY_INCONSISTENCY').length).toBe(1);
    expect(byCode('PAYMENT_CART_INVALID_QUANTITY_ACCEPTED').length).toBe(1);
    // The truncated /api/cart?variant=2 entry must never produce a second subtotal finding.
    expect(res.findings.filter((f) => f.endpoint === '/api/cart?variant=2').length).toBe(0);

    expect(byCode('PAYMENT_ORDER_STATUS_INCONSISTENCY').length).toBe(1);
    const orderFinding = byCode('PAYMENT_ORDER_STATUS_INCONSISTENCY')[0]!;
    expect(String(orderFinding.description)).toContain('does not match recorded payment amount');

    expect(byCode('PAYMENT_IDEMPOTENCY_FIELD_OBSERVED').length).toBe(1);
    expect(byCode('PAYMENT_IDEMPOTENCY_FIELD_OBSERVED')[0]!.classification).toBe('INFORMATIONAL');

    expect(res.findings.every((f) => f.classification !== 'CONFIRMED')).toBe(true);
    for (const f of res.findings) {
      const ev = f.evidenceRecord as EvidenceRecord;
      expect(ev.testEnvironment).toBe('PRODUCTION');
      expect(ev.sha256.length).toBe(64);
    }

    expect(res.testCoverage.priceValidation.checked).toBe(true);
    expect(res.testCoverage.cartIntegrity.checked).toBe(true);
    expect(res.testCoverage.orderIntegrity.checked).toBe(true);
    expect(res.testCoverage.paymentVerification.checked).toBe(true);
    expect(res.notTestedChecks.some((c) => c.check === 'Active Server-Side Price/Quantity Tampering Verification')).toBe(true);

    const html = buildReportHtml({
      title: 'HAR Evidence Payment PDF Test',
      generatedAt: new Date(),
      requestId: 'req-har-1',
      runId: 'run-har-1',
      host: 'shop.example.com',
      status: 'COMPLETED',
      summary: res.summary,
      scopeNote: res.limitationsNote,
      paymentAssessment: res,
      findings: res.findings,
    });
    expect(html).toContain('Payment &amp; Price Integrity Test Coverage');
    expect(html).toContain('Server-Side Price Validation');
    expect(html).toContain('CHECKED');
    expect(html).toContain('Sanitized Request Body');
    expect(html).toContain('Test Environment');
    expect(html).toContain('PRODUCTION');
  });

  it('runs active price-validation checks against a synthetic lab site end-to-end through the browser engine', async () => {
    const site = await startLabSite((req, res) => {
      const url = req.url ?? '/';
      if (url === '/api/cart') {
        res.writeHead(200, { 'content-type': 'application/json' }).end(
          JSON.stringify({ items: [{ sku: 'a', unitPrice: 15, quantity: 3 }], subtotal: 999, currency: 'USD' }),
        );
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' }).end(
        '<html><body><script>fetch("/api/cart");</script></body></html>',
      );
    });

    try {
      const browserRes = await runAutomatedBrowserAssessment({
        targetUrl: site.url,
        approvedScope: ['127.0.0.1'],
        allowPrivateNetworks: true,
        maxPages: 1,
        timeoutMs: 15_000,
      });

      const paymentRes = await runProductionPaymentSecurityAssessment({
        scanId: 'scan-lab-e2e',
        targetUrl: site.url,
        policy: { allowedHostPatterns: ['127.0.0.1'], allowPrivateNetworks: true },
        harEvidence: browserRes.sanitizedHar,
      });

      expect(paymentRes.testEnvironment).toBe('LOCAL_LAB');
      expect(paymentRes.findings.some((f) => f.code === 'PAYMENT_CART_SUBTOTAL_MISMATCH')).toBe(true);
    } finally {
      await site.close();
    }
  }, 25_000);

  it('runs authorized active cart tampering only when activeTamperingAuthorized is true, and confirms CONFIRMED vs rejected outcomes', async () => {
    const cartHar = (url: string): SanitizedHarEntry => ({
      url,
      method: 'POST',
      resourceType: 'fetch',
      status: 200,
      contentType: 'application/json',
      durationMs: 5,
      sanitizedRequestHeaders: {},
      sanitizedResponseHeaders: {},
      responseExcerpt: '',
      sanitizedRequestBody: JSON.stringify({ sku: 'widget-1', quantity: 2, unitPrice: 25 }),
      sanitizedResponseBody: JSON.stringify({ sku: 'widget-1', quantity: 2, unitPrice: 25, accepted: true }),
      requestBodyCaptured: true,
      responseBodyCaptured: true,
      bodyTruncated: false,
      redactionApplied: true,
    });

    // Vulnerable lab site: blindly echoes back whatever quantity/unitPrice it is sent.
    const vulnerableSite = await startLabSite((req, res) => {
      let raw = '';
      req.on('data', (c) => (raw += c));
      req.on('end', () => {
        const parsed = JSON.parse(raw || '{}');
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ ...parsed, accepted: true }));
      });
    });

    // Safe lab site: always recomputes from its own catalog, never reflects the submitted values.
    const safeSite = await startLabSite((req, res) => {
      let raw = '';
      req.on('data', (c) => (raw += c));
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'application/json' }).end(
          JSON.stringify({ sku: 'widget-1', quantity: 2, unitPrice: 25, accepted: true }),
        );
      });
    });

    try {
      // Not authorized: no active probes are attempted at all.
      const notAuthorized = await runProductionPaymentSecurityAssessment({
        scanId: 'scan-active-tampering-unauthorized',
        targetUrl: vulnerableSite.url,
        policy: { allowedHostPatterns: ['127.0.0.1'], allowPrivateNetworks: true },
        harEvidence: [cartHar(`${vulnerableSite.url}/api/cart/items`)],
      });
      expect(notAuthorized.requestsSent).toBe(0);
      expect(notAuthorized.findings.some((f) => String(f.code).startsWith('PAYMENT_ACTIVE_'))).toBe(false);
      expect(notAuthorized.notTestedChecks.some((c) => c.check === 'Active Server-Side Price/Quantity Tampering Verification')).toBe(true);

      // Authorized against the vulnerable site: server reflects the tampered values back -> CONFIRMED.
      const vulnerableRes = await runProductionPaymentSecurityAssessment({
        scanId: 'scan-active-tampering-vulnerable',
        targetUrl: vulnerableSite.url,
        policy: { allowedHostPatterns: ['127.0.0.1'], allowPrivateNetworks: true },
        harEvidence: [cartHar(`${vulnerableSite.url}/api/cart/items`)],
        activeTamperingAuthorized: true,
      });
      expect(vulnerableRes.testEnvironment).toBe('AUTHORIZED_STAGING');
      expect(vulnerableRes.requestsSent).toBeGreaterThan(0);
      expect(vulnerableRes.findings.some((f) => f.code === 'PAYMENT_ACTIVE_QUANTITY_TAMPERING_ACCEPTED')).toBe(true);
      expect(vulnerableRes.findings.some((f) => f.code === 'PAYMENT_ACTIVE_PRICE_TAMPERING_ACCEPTED')).toBe(true);
      const confirmedFinding = vulnerableRes.findings.find((f) => f.code === 'PAYMENT_ACTIVE_QUANTITY_TAMPERING_ACCEPTED')!;
      expect(confirmedFinding.classification).toBe('CONFIRMED');
      expect(confirmedFinding.severity).toBe('CRITICAL');

      // Authorized against the safe site: tampered values are never reflected -> REJECTED, not CONFIRMED.
      const safeRes = await runProductionPaymentSecurityAssessment({
        scanId: 'scan-active-tampering-safe',
        targetUrl: safeSite.url,
        policy: { allowedHostPatterns: ['127.0.0.1'], allowPrivateNetworks: true },
        harEvidence: [cartHar(`${safeSite.url}/api/cart/items`)],
        activeTamperingAuthorized: true,
      });
      expect(safeRes.requestsSent).toBeGreaterThan(0);
      expect(safeRes.findings.some((f) => f.code === 'PAYMENT_ACTIVE_QUANTITY_TAMPERING_ACCEPTED')).toBe(false);
      expect(safeRes.findings.some((f) => f.code === 'PAYMENT_ACTIVE_QUANTITY_TAMPERING_REJECTED')).toBe(true);
      expect(safeRes.findings.find((f) => f.code === 'PAYMENT_ACTIVE_QUANTITY_TAMPERING_REJECTED')!.classification).toBe('INFORMATIONAL');

      // Checkout/payment endpoints are never touched by active tampering, authorized or not.
      const checkoutHar = cartHar(`${vulnerableSite.url}/api/checkout`);
      const checkoutRes = await runProductionPaymentSecurityAssessment({
        scanId: 'scan-active-tampering-checkout-blocked',
        targetUrl: vulnerableSite.url,
        policy: { allowedHostPatterns: ['127.0.0.1'], allowPrivateNetworks: true },
        harEvidence: [checkoutHar],
        activeTamperingAuthorized: true,
      });
      expect(checkoutRes.findings.some((f) => String(f.code).startsWith('PAYMENT_ACTIVE_'))).toBe(false);
    } finally {
      await vulnerableSite.close();
      await safeSite.close();
    }
  }, 30_000);
});
