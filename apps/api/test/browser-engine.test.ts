import { describe, expect, it } from 'vitest';
import { runAutomatedBrowserAssessment } from '../src/modules/deep-scan-requests/browser-engine';
import { renderAssessmentPdf } from '../src/modules/deep-scan-requests/pdf-report';
import type { ApiAuthzStoredConfig } from '../src/modules/deep-scan-requests/website-config';
import { startLabSite } from './helpers';

describe('automated Playwright browser assessment engine', () => {
  it('captures hydrated APIs, blocks unsafe checkout POSTs & out-of-scope calls, redacts HAR, and cleans up', async () => {
    let checkoutHits = 0;
    const site = await startLabSite((req, res) => {
      const url = req.url ?? '/';
      if (url.startsWith('/api/checkout')) {
        checkoutHits += 1;
        res.writeHead(500).end('Blocked checkout should never reach server');
        return;
      }
      if (url === '/api/catalog') {
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ items: [{ id: 1, price: 49 }] }));
        return;
      }
      if (url === '/products') {
        res.writeHead(200, { 'content-type': 'text/html' }).end('<html><title>Products</title><body>Catalog</body></html>');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' }).end(`
        <html>
          <head><title>Synthetic Shop</title></head>
          <body>
            <a href="/products">Products</a>
            <script src="https://js.stripe.com/v3/"></script>
            <script src="https://evil.example.org/tracker.js"></script>
            <script>
              localStorage.setItem('auth_token', 'super-secret-browser-jwt');
              fetch('/api/catalog');
              fetch('/api/checkout', { method: 'POST', body: '{}' }).catch(() => {});
              fetch('http://169.254.169.254/latest/meta-data/').catch(() => {});
            </script>
          </body>
        </html>
      `);
    }, 8081);

    try {
      const authConfig: ApiAuthzStoredConfig = {
        authType: 'BEARER',
        unauthenticatedPath: '/api/catalog',
        ownerResourcePath: '/api/catalog',
        crossTenantResourcePath: '/api/catalog',
        endpoints: [],
        ownerBearerToken: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhY2N0QSJ9.browserSecretSig',
      };

      const res = await runAutomatedBrowserAssessment({
        targetUrl: site.url,
        approvedScope: ['127.0.0.1'],
        allowPrivateNetworks: true,
        authConfig,
        maxPages: 4,
        timeoutMs: 20_000,
      });

      expect(checkoutHits).toBe(0);
      expect(res.cleanupCompleted).toBe(true);
      expect(res.status).toBe('COMPLETED');
      expect(res.authStatus).toBe('AUTHENTICATED');
      expect(res.pagesVisited.length).toBeGreaterThanOrEqual(2);
      expect(res.discoveredApiEndpoints.includes('/api/catalog')).toBe(true);
      expect(res.paymentProvidersDetected.includes('Stripe')).toBe(true);
      expect(res.blockedRequestsCount).toBeGreaterThanOrEqual(2);
      expect(res.thirdPartyAllowedCount).toBeGreaterThanOrEqual(0);
      expect(res.sensitiveStorageKeys.includes('auth_token')).toBe(true);
      expect(res.findings.some((f) => f.code === 'BROWSER_SENSITIVE_STORAGE_KEYS')).toBe(true);

      const harText = JSON.stringify(res.sanitizedHar);
      expect(harText.includes('browserSecretSig')).toBe(false);

      const pdf = renderAssessmentPdf({
        title: 'Browser Assessment PDF Test',
        generatedAt: new Date(),
        requestId: 'req-b1',
        runId: 'run-b1',
        host: '127.0.0.1',
        status: 'COMPLETED',
        summary: res.summary,
        scopeNote: 'Synthetic browser test',
        browserAssessment: {
          status: res.status,
          authStatus: res.authStatus,
          authNote: res.authNote,
          pagesVisitedCount: res.pagesVisited.length,
          discoveredApiEndpoints: res.discoveredApiEndpoints,
          paymentProvidersDetected: res.paymentProvidersDetected,
          sanitizedHarCount: res.sanitizedHar.length,
          cookiesObservedCount: res.cookiesObserved.length,
          sensitiveStorageKeys: res.sensitiveStorageKeys,
          blockedRequestsCount: res.blockedRequestsCount,
          screenshotsCaptured: res.screenshotsCaptured,
          cleanupCompleted: res.cleanupCompleted,
        },
        findings: res.findings,
      });
      const pdfText = pdf.bytes.toString('ascii');
      expect(pdfText.includes('BROWSER & NETWORK ASSESSMENT')).toBe(true);
      expect(pdfText.includes('/api/catalog')).toBe(true);
      expect(pdfText.includes('Cleanup: VERIFIED')).toBe(true);
      expect(pdfText.includes('browserSecretSig')).toBe(false);
    } finally {
      await site.close();
    }
  }, 30_000);

  it('pauses automated login safely without bypassing when CAPTCHA is present', async () => {
    const site = await startLabSite((req, res) => {
      if ((req.url ?? '/') === '/login') {
        res.writeHead(200, { 'content-type': 'text/html' }).end(
          '<html><body><form><div class="g-recaptcha"></div><input type="email"/><input type="password"/></form></body></html>',
        );
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' }).end('<html><title>Home</title><body>Public</body></html>');
    }, 8082);

    try {
      const res = await runAutomatedBrowserAssessment({
        targetUrl: site.url,
        approvedScope: ['127.0.0.1'],
        allowPrivateNetworks: true,
        authConfig: {
          authType: 'SESSION_LOGIN',
          unauthenticatedPath: '/',
          ownerResourcePath: '/',
          crossTenantResourcePath: '/',
          endpoints: [],
          accountAEmail: 'user@example.com',
          accountAPassword: 'Password123!',
        },
        maxPages: 2,
        timeoutMs: 15_000,
      });
      expect(res.authStatus).toBe('MANUAL_INTERVENTION_REQUIRED');
      expect(res.status).toBe('PARTIALLY_COMPLETED');
      expect(res.cleanupCompleted).toBe(true);
    } finally {
      await site.close();
    }
  }, 25_000);

  it('captures sanitized request/response bodies for in-scope cart/checkout traffic, redacts them, and never captures third-party bodies', async () => {
    let checkoutHits = 0;
    const site = await startLabSite((req, res) => {
      const url = req.url ?? '/';
      if (url === '/api/cart') {
        res.writeHead(200, { 'content-type': 'application/json' }).end(
          JSON.stringify({ items: [{ sku: 'a', unitPrice: 10, quantity: 2 }], subtotal: 20, currency: 'USD' }),
        );
        return;
      }
      if (url.startsWith('/api/checkout')) {
        checkoutHits += 1;
        res.writeHead(500).end('Blocked checkout should never reach server');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' }).end(`
        <html>
          <head><title>Synthetic Shop</title></head>
          <body>
            <script>
              fetch('/api/cart');
              fetch('/api/checkout', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ unitPrice: 1, quantity: 1, cardNumber: '4111111111111111', cvv: '123' }),
              }).catch(() => {});
            </script>
          </body>
        </html>
      `);
    });

    try {
      const res = await runAutomatedBrowserAssessment({
        targetUrl: site.url,
        approvedScope: ['127.0.0.1'],
        allowPrivateNetworks: true,
        maxPages: 1,
        timeoutMs: 15_000,
      });

      expect(checkoutHits).toBe(0);
      expect(res.cleanupCompleted).toBe(true);

      const cartEntry = res.sanitizedHar.find((h) => h.url.includes('/api/cart') && !h.blockedByGuard);
      expect(cartEntry).toBeDefined();
      expect(cartEntry!.responseBodyCaptured).toBe(true);
      expect(cartEntry!.sanitizedResponseBody).toContain('"unitPrice":10');
      expect(cartEntry!.redactionApplied).toBe(true);

      const checkoutEntry = res.sanitizedHar.find((h) => h.url.includes('/api/checkout') && h.blockedByGuard);
      expect(checkoutEntry).toBeDefined();
      expect(checkoutEntry!.requestBodyCaptured).toBe(true);
      expect(checkoutEntry!.sanitizedRequestBody).toContain('"unitPrice":1');
      expect(checkoutEntry!.sanitizedRequestBody).not.toContain('4111111111111111');
      expect(checkoutEntry!.sanitizedRequestBody).not.toContain('"cvv":"123"');

      const harText = JSON.stringify(res.sanitizedHar);
      expect(harText).not.toContain('4111111111111111');
      expect(harText).not.toContain('"cvv":"123"');
    } finally {
      await site.close();
    }
  }, 25_000);

  it('confirms a DOM-based XSS data flow when URL-fragment data reaches innerHTML', async () => {
    const site = await startLabSite((_req, res) => {
      // Deliberately vulnerable: reflects location.hash into innerHTML on load.
      res.writeHead(200, { 'content-type': 'text/html' }).end(`
        <html>
          <head><title>DOM XSS Lab</title></head>
          <body>
            <div id="out"></div>
            <script>
              var frag = decodeURIComponent(location.hash.slice(1));
              document.getElementById('out').innerHTML = 'Hello ' + frag;
            </script>
          </body>
        </html>
      `);
    });

    try {
      const res = await runAutomatedBrowserAssessment({
        targetUrl: site.url,
        approvedScope: ['127.0.0.1'],
        allowPrivateNetworks: true,
        maxPages: 1,
        timeoutMs: 15_000,
      });

      const domXss = res.findings.find((f) => f.code === 'DOM_XSS_SINK_CONFIRMED');
      expect(domXss).toBeDefined();
      expect(domXss!.classification).toBe('CONFIRMED');
      expect(String((domXss!.evidence as { sinks?: string[] }).sinks?.join(' '))).toContain('innerHTML');
    } finally {
      await site.close();
    }
  }, 25_000);

  it('does not report DOM XSS on a page that safely uses textContent', async () => {
    const site = await startLabSite((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' }).end(`
        <html>
          <head><title>Safe Lab</title></head>
          <body>
            <div id="out"></div>
            <script>
              var frag = decodeURIComponent(location.hash.slice(1));
              document.getElementById('out').textContent = 'Hello ' + frag;
            </script>
          </body>
        </html>
      `);
    });

    try {
      const res = await runAutomatedBrowserAssessment({
        targetUrl: site.url,
        approvedScope: ['127.0.0.1'],
        allowPrivateNetworks: true,
        maxPages: 1,
        timeoutMs: 15_000,
      });
      expect(res.findings.some((f) => f.code === 'DOM_XSS_SINK_CONFIRMED')).toBe(false);
    } finally {
      await site.close();
    }
  }, 25_000);
});
