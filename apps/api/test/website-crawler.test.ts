import { describe, expect, it } from 'vitest';
import { canonicalizeCrawlUrl } from '../src/lib/website-crawler';
import { runAssessment } from '../src/modules/assessments/engine';
import { call, createApprovedScanRequest, createLegacyTestApp, enableMfa, inDays, signupWithOrg, startLabSite, targetInput, type Client } from './helpers';

const legacyApp = createLegacyTestApp();

const LAB_CRAWL_PORT = 8443; // allow-listed public scan port distinct from 8080/8081/8082
const APPROVAL = {
  authorizerName: 'Jordan Owner',
  authorizerTitle: 'CTO',
  attestationText: 'I confirm I own this website and authorize PaymentProof crawling and inspection within the stated scope.',
};

async function waitForAssessment(c: Client, id: string, status: string, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const res = await call(c, 'get', `/api/v1/assessments/${id}`).expect(200);
    if (res.body.assessment.status === status) return res.body.assessment;
    if (Date.now() > deadline) throw new Error(`Timed out waiting for assessment ${id} to reach ${status}`);
    await new Promise((r) => setTimeout(r, 100));
  }
}

// Public scans now run fire-and-forget in the background (POST responds with
// the RUNNING row immediately — see public-scan/routes.ts), so this polls
// GET /:id for completion instead of expecting the finished report inline.
async function waitForPublicScan(c: Client, id: string, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const res = await call(c, 'get', `/api/v1/public-scans/${id}`).expect(200);
    const scan = res.body.scan;
    if (scan.status === 'COMPLETED' || scan.status === 'FAILED') return scan;
    if (Date.now() > deadline) throw new Error(`Timed out waiting for public scan ${id} to finish; last status was ${scan.status}`);
    await new Promise((r) => setTimeout(r, 100));
  }
}

describe('website crawling & public source inspection module', () => {
  it('canonicalizes URLs, strips tracking params, and prevents infinite path-repetition loops', () => {
    const base = new URL('https://shop.example.com/');
    expect(canonicalizeCrawlUrl('/products/1/?utm_source=ads&b=2&a=1#reviews', base)?.toString()).toBe('https://shop.example.com/products/1?a=1&b=2');
    // Repeating directory segments >= 3 times are rejected to prevent infinite crawl traps
    expect(canonicalizeCrawlUrl('/shop/cat/shop/cat/shop/item', base)).toBeNull();
    // Excessive query-parameter permutations (>4) are skipped
    expect(canonicalizeCrawlUrl('/products?a=1&b=2&c=3&d=4&e=5', base)).toBeNull();
  });

  it('crawls multi-page site, parses robots/sitemap, inspects JS/CSS/JSON/sourcemaps, discovers APIs, and flags public security issues without touching protected or out-of-scope URLs', async () => {
    const c = await signupWithOrg();
    let logoutHit = false;
    let protectedAdminRetried = 0;

    const site = await startLabSite((req, res) => {
      const u = req.url ?? '/';
      const origin = `http://127.0.0.1:${LAB_CRAWL_PORT}`;

      if (u === '/robots.txt') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        return res.end(`User-agent: *\nDisallow: /admin/secret-console\nAllow: /\nSitemap: ${origin}/sitemap.xml\n`);
      }
      if (u === '/sitemap.xml') {
        res.writeHead(200, { 'content-type': 'application/xml' });
        return res.end(
          `<?xml version="1.0" encoding="UTF-8"?><urlset><url><loc>${origin}/products/pro-plan</loc></url><url><loc>${origin}/register</loc></url></urlset>`,
        );
      }
      if (u === '/' || u.startsWith('/?utm_source=')) {
        res.writeHead(200, { 'content-type': 'text/html' });
        return res.end(`<!doctype html><html><head><title>Acme Storefront</title>
          <link rel="stylesheet" href="/assets/site.css">
          <link rel="manifest" href="/config/public-settings.json">
          </head><body>
          <!-- TODO: remove staging bypass hint before launch -->
          <nav>
            <a href="/products/pro-plan">Product</a>
            <a href="/products/pro-plan?utm_source=nav">Duplicate Product Link</a>
            <a href="/cart">Cart</a>
            <a href="/checkout">Checkout</a>
            <a href="/login">Login</a>
            <a href="/logout">Logout (must never be followed)</a>
            <a href="/admin-panel">Protected Admin</a>
            <a href="http://evil-out-of-scope.example/phish">External Out of Scope</a>
          </nav>
          <script src="/assets/checkout-bundle.js"></script>
          </body></html>`);
      }
      if (u === '/products/pro-plan') {
        res.writeHead(200, { 'content-type': 'text/html' });
        return res.end(`<html><head><title>Pro Plan Product</title></head><body><h1>Pro Plan</h1><button>Add to cart</button></body></html>`);
      }
      if (u === '/cart') {
        res.writeHead(200, { 'content-type': 'text/html' });
        return res.end(`<html><head><title>Your Shopping Cart</title></head><body><a href="/checkout">Proceed to Checkout</a></body></html>`);
      }
      if (u === '/checkout') {
        res.writeHead(200, { 'content-type': 'text/html' });
        return res.end(`<html><head><title>Secure Checkout & Payment</title></head><body>
          <form action="/api/orders/confirm" method="post" novalidate>
            <input type="hidden" name="amountCents" value="4999">
            <input type="text" name="card_number">
          </form>
          <script src="https://js.stripe.com/v3/"></script>
          <script src="/assets/checkout-bundle.js"></script>
        </body></html>`);
      }
      if (u === '/login') {
        res.writeHead(200, { 'content-type': 'text/html' });
        return res.end(`<html><head><title>Customer Sign In</title></head><body>
          <form action="/api/auth/session" method="post"><input name="email"><input type="password" name="password"></form>
          <a href="/login?redirect=https://attacker.example/steal">Continue</a>
        </body></html>`);
      }
      if (u === '/register') {
        res.writeHead(200, { 'content-type': 'text/html' });
        return res.end(`<html><head><title>Create Account</title></head><body><form action="/api/auth/register" method="post"><input name="email"></form></body></html>`);
      }
      if (u === '/logout') {
        logoutHit = true;
        res.writeHead(200, { 'content-type': 'text/html' });
        return res.end('logged out');
      }
      if (u === '/admin-panel') {
        protectedAdminRetried++;
        res.writeHead(401, { 'content-type': 'text/html' });
        return res.end('<html><head><title>401 Unauthorized</title></head></html>');
      }
      if (u === '/assets/site.css') {
        res.writeHead(200, { 'content-type': 'text/css' });
        return res.end('body { color: #111; }');
      }
      if (u === '/config/public-settings.json') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ apiBase: 'http://10.20.30.40:8080/internal', currency: 'USD' }));
      }
      if (u === '/assets/checkout-bundle.js') {
        res.writeHead(200, { 'content-type': 'application/javascript' });
        // Build test-pattern key dynamically so static secret scanners do not trip on the test file itself
        const fakeStripeSecret = ['sk', 'test', '51HAbCdEfGhIjKlMnOpQrStUv'].join('_');
        const mapComment = ['//#', 'sourceMappingURL=checkout-bundle.js.map'].join(' ');
        return res.end(`
          const gatewayKey = "${fakeStripeSecret}";
          async function pay(cartId) {
            const res = await fetch("/api/v1/payments/create-intent", {
              method: "POST",
              headers: { "Authorization": "Bearer token", "X-CSRF-Token": "csrf" },
              credentials: "include",
              body: JSON.stringify({ cartId, amount: 4999, paid: true })
            });
            const data = await res.json();
            document.getElementById("receipt").innerHTML = location.hash + data.clientSecret;
            return data.orderStatus;
          }
          ${mapComment}
        `);
      }
      if (u === '/assets/checkout-bundle.js.map') {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ version: 3, file: 'checkout-bundle.js', sources: ['src/checkout.ts'], mappings: 'AAAA' }));
      }
      res.writeHead(404).end();
    }, LAB_CRAWL_PORT);

    try {
      const approved = await createApprovedScanRequest(c, { websiteUrl: site.url });
      const posted = await call(c, 'post', '/api/v1/public-scans', { requestId: approved.id, maxPages: 15, maxDepth: 2 }).expect(202);
      const scan = await waitForPublicScan(c, posted.body.scan.id);
      expect(scan.status).toBe('COMPLETED');
      const crawlMod = (scan.modules as Array<{ module: string; findings: Array<{ code: string }>; data: Record<string, unknown> }>).find(
        (m) => m.module === 'website_crawl',
      );
      expect(crawlMod).toBeDefined();

      const report = crawlMod!.data as {
        scopeNote: string;
        stats: Record<string, number>;
        robots: { found: boolean; adminOrSensitiveDisallows: string[] };
        sitemap: { found: boolean; discoveredUrls: string[] };
        categorizedPages: Record<string, string[]>;
        apiDiscovery: Array<{ endpoint: string; methods: string[]; category: string; authIndicators: string[]; requestFields: string[] }>;
        pages: Array<{ finalUrl: string; findings: Array<{ code: string }> }>;
      };

      // Honest scope disclaimer present
      expect(report.scopeNote).toMatch(/Private server-side source code and protected endpoints were not accessed/i);

      // robots.txt & sitemap.xml parsed
      expect(report.robots.found).toBe(true);
      expect(report.robots.adminOrSensitiveDisallows).toContain('/admin/secret-console');
      expect(report.sitemap.found).toBe(true);
      expect(report.sitemap.discoveredUrls.some((u) => u.endsWith('/register'))).toBe(true);

      // E-commerce & auth page categories discovered
      expect((report.categorizedPages.product ?? []).length).toBeGreaterThan(0);
      expect((report.categorizedPages.cart ?? []).length).toBeGreaterThan(0);
      expect((report.categorizedPages.checkout ?? []).length).toBeGreaterThan(0);
      expect((report.categorizedPages.payment ?? []).length).toBeGreaterThan(0);
      expect((report.categorizedPages.login ?? []).length).toBeGreaterThan(0);
      expect((report.categorizedPages.registration ?? []).length).toBeGreaterThan(0);

      // Resource inspection counts (JS, CSS, JSON config, public sourcemap)
      expect(report.stats.jsFilesInspected).toBeGreaterThanOrEqual(1);
      expect(report.stats.cssFilesInspected).toBeGreaterThanOrEqual(1);
      expect(report.stats.jsonConfigsInspected).toBeGreaterThanOrEqual(1);
      expect(report.stats.sourceMapsAccessible).toBe(1);

      // Public API discovery (payment, checkout/order, auth)
      const paymentIntentApi = report.apiDiscovery.find((a) => a.endpoint === '/api/v1/payments/create-intent');
      expect(paymentIntentApi).toBeDefined();
      expect(paymentIntentApi?.methods).toContain('POST');
      expect(paymentIntentApi?.category).toBe('payment');
      expect(paymentIntentApi?.authIndicators).toEqual(expect.arrayContaining(['Bearer Authorization header', 'CSRF header', 'Cookie session credentials']));
      expect(paymentIntentApi?.requestFields).toEqual(expect.arrayContaining(['cartId', 'amount', 'paid']));
      expect(report.apiDiscovery.some((a) => a.endpoint === '/api/orders/confirm')).toBe(true);
      expect(report.apiDiscovery.some((a) => a.endpoint === '/api/auth/session')).toBe(true);

      // Security detections across crawled pages & frontend source (with raw secrets redacted!)
      const codes = new Set(crawlMod!.findings.map((f) => f.code));
      expect(codes.has('EXPOSED_STRIPE_SECRET_KEY')).toBe(true);
      expect(codes.has('RAW_CARD_FIELD_ON_MERCHANT_DOM')).toBe(true);
      expect(codes.has('CLIENT_SIDE_PRICE_AUTHORITY')).toBe(true);
      expect(codes.has('CLIENT_SIDE_PAID_STATUS_TRUST_INDICATOR')).toBe(true);
      expect(codes.has('DOM_XSS_SINK_INDICATOR')).toBe(true);
      expect(codes.has('UNVALIDATED_REDIRECT_INDICATOR')).toBe(true);
      expect(codes.has('PASSWORD_INPUT_OVER_PLAIN_HTTP')).toBe(true);
      expect(codes.has('PUBLIC_SOURCEMAP_EXPOSED')).toBe(true);
      expect(codes.has('INTERNAL_IP_OR_HOST_DISCLOSURE')).toBe(true);
      expect(codes.has('PAYMENT_PAGE_THIRD_PARTY_SCRIPT_WITHOUT_SRI')).toBe(true);

      // Raw Stripe key value must be redacted from stored JSON!
      expect(JSON.stringify({ scan })).not.toContain('51HAbCdEfGhIjKlMnOpQrStUv');

      // Safety checks: /logout was never requested, 401 /admin-panel was not brute-forced or retried
      expect(logoutHit).toBe(false);
      expect(protectedAdminRetried).toBe(1);
    } finally {
      await site.close();
    }
  }, 25_000);

  it('executes WEBSITE_CRAWL inside an authorized Assessment and exposes results via GET /assessments/:id/results while respecting AssessmentScope', async () => {
    const c = await signupWithOrg(undefined, legacyApp);
    let expectedToken = '';
    const site = await startLabSite((req, res) => {
      if (req.url === '/.well-known/paymentproof-verification.txt') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        return res.end(expectedToken);
      }
      if (req.url === '/checkout') {
        res.writeHead(200, { 'content-type': 'text/html' });
        return res.end('<html><head><title>Checkout</title></head><body><form action="/api/checkout/pay" method="post"><input name="amount" value="100"></form></body></html>');
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><head><title>Authorized Shop</title></head><body><a href="/checkout">Checkout</a></body></html>');
    });

    try {
      const createdT = await call(c, 'post', '/api/v1/targets', targetInput({ url: site.url, environment: 'LOCAL_LAB' })).expect(201);
      const targetId = createdT.body.target.id as string;
      const startV = await call(c, 'post', `/api/v1/targets/${targetId}/verify`, { method: 'HTTP_FILE' }).expect(201);
      expectedToken = startV.body.verification.instructions.expectedValue;
      await call(c, 'post', `/api/v1/targets/${targetId}/verify/check`).expect(200);
      await enableMfa(c);
      await call(c, 'post', `/api/v1/targets/${targetId}/approve`, { ...APPROVAL, level: 'PASSIVE', validUntil: inDays(30) }).expect(200);

      const createdA = await call(c, 'post', '/api/v1/assessments', {
        targetId,
        name: 'Authorized passive crawl',
        mode: 'PASSIVE',
        allowedMethods: ['PASSIVE_HTTP', 'WEBSITE_CRAWL'],
        includeScope: ['127.0.0.1'],
        startsAt: new Date().toISOString(),
        expiresAt: inDays(5),
        rateLimitPerMinute: 60,
      }).expect(201);
      const aId = createdA.body.assessment.id as string;
      await call(c, 'post', `/api/v1/assessments/${aId}/approve`, { attestationText: 'Approved for passive crawl inspection.' }).expect(200);
      await call(c, 'post', `/api/v1/assessments/${aId}/start`).expect(200);
      await runAssessment(aId);
      await waitForAssessment(c, aId, 'COMPLETED');

      const resultsRes = await call(c, 'get', `/api/v1/assessments/${aId}/results`).expect(200);
      const crawlResult = (resultsRes.body.results as Array<{ module: string; data: { data: { stats: { pagesCrawled: number } } } }>).find(
        (r) => r.module === 'website_crawl',
      );
      expect(crawlResult).toBeDefined();
      expect(crawlResult!.data.data.stats.pagesCrawled).toBe(2);
      expect(resultsRes.body.findings.length).toBeGreaterThan(0);
    } finally {
      await site.close();
    }
  }, 25_000);
});
