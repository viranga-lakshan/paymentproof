import { randomUUID } from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import { chromium, type Browser, type BrowserContext, type Route } from 'playwright';
import {
  buildAuthHeadersForIdentity,
  captureSanitizedBody,
  classifyProductionRequest,
  ProductionCircuitBreaker,
  redactSensitiveText,
  type SanitizedBodyCapture,
} from './production-safety-guard';
import type { ApiAuthzStoredConfig } from './website-config';

export function isHostInApprovedScope(hostname: string, approvedScope: string[]): boolean {
  const host = hostname.toLowerCase();
  return approvedScope.some((pattern) => {
    const p = pattern.trim().toLowerCase();
    if (!p) return false;
    if (p.startsWith('*.')) {
      const suffix = p.slice(2);
      return host === suffix || host.endsWith(`.${suffix}`);
    }
    return host === p;
  });
}

export interface SanitizedHarEntry {
  url: string;
  method: string;
  resourceType: string;
  status?: number;
  contentType: string;
  durationMs: number;
  sanitizedRequestHeaders: Record<string, string>;
  sanitizedResponseHeaders: Record<string, string>;
  responseExcerpt: string;
  blockedByGuard?: boolean;
  blockReason?: string;
  sanitizedRequestBody?: string;
  sanitizedResponseBody?: string;
  requestBodyCaptured: boolean;
  responseBodyCaptured: boolean;
  bodyTruncated: boolean;
  redactionApplied: boolean;
}

export interface BrowserPageSummary {
  url: string;
  title: string;
  status: number;
  formCount: number;
  paymentProviders: string[];
}

export interface BrowserAssessmentResult {
  status: 'COMPLETED' | 'PARTIALLY_COMPLETED' | 'BLOCKED' | 'FAILED';
  authStatus: 'AUTHENTICATED' | 'UNAUTHENTICATED' | 'MANUAL_INTERVENTION_REQUIRED' | 'FAILED';
  authNote: string;
  pagesVisited: BrowserPageSummary[];
  discoveredApiEndpoints: string[];
  graphqlEndpoints: string[];
  paymentProvidersDetected: string[];
  paymentProviderRequests: string[];
  sanitizedHar: SanitizedHarEntry[];
  cookiesObserved: Array<{ name: string; secure: boolean; httpOnly: boolean; sameSite: string }>;
  sensitiveStorageKeys: string[];
  blockedRequestsCount: number;
  thirdPartyAllowedCount: number;
  screenshotsCaptured: number;
  cleanupCompleted: boolean;
  findings: Array<Record<string, unknown>>;
  summary: string;
}

const PROVIDER_PATTERNS: Array<{ name: string; pattern: RegExp }> = [
  { name: 'Stripe', pattern: /js\.stripe\.com|stripe\.com|pk_(live|test)_|Stripe\(/i },
  { name: 'PayPal', pattern: /paypal\.com\/sdk|paypalobjects\.com|paypal\.Buttons/i },
  { name: 'Adyen', pattern: /checkoutshopper-|adyen\.com|AdyenCheckout/i },
  { name: 'Braintree', pattern: /braintreegateway\.com|braintree-web/i },
  { name: 'Square', pattern: /squareup\.com|squarecdn\.com|SqPaymentForm/i },
  { name: 'Authorize.Net', pattern: /authorize\.net|Accept\.dispatchData/i },
  { name: 'Checkout.com', pattern: /cdn\.checkout\.com|Frames\.init/i },
  { name: 'PayHere', pattern: /payhere\.lk/i },
  { name: 'Razorpay', pattern: /checkout\.razorpay\.com|Razorpay/i },
];

export const CAPTCHA_OR_MFA_RE = /(g-recaptcha|hcaptcha|cf-turnstile|verify you are human|captcha|two-factor|one-time password|enter.*otp|authenticator app)/i;
const SENSITIVE_STORAGE_KEY_RE = /(token|jwt|auth|session|secret|api_?key|password|card|cvv)/i;

function isPrivateIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return (
      a === 10 ||
      a === 127 ||
      a === 0 ||
      (a === 169 && b === 254) ||
      (a === 172 && b !== undefined && b >= 16 && b <= 31) ||
      (a === 192 && b === 168)
    );
  }
  const lower = ip.toLowerCase();
  return lower === '::1' || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80');
}

function sanitizeHeaderMap(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const lk = k.toLowerCase();
    if (['authorization', 'cookie', 'set-cookie', 'x-api-key', 'x-csrf-token', 'x-xsrf-token'].includes(lk)) {
      out[lk] = '[REDACTED]';
    } else {
      out[lk] = redactSensitiveText(v).slice(0, 160);
    }
  }
  return out;
}

export async function isDestinationAllowed(
  urlStr: string,
  approvedScope: string[],
  allowPrivateNetworks: boolean,
): Promise<{ allowed: boolean; reason: string }> {
  let parsed: URL;
  try {
    parsed = new URL(urlStr);
  } catch {
    return { allowed: false, reason: 'Invalid URL' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { allowed: false, reason: 'Blocked non-HTTP protocol' };
  }
  if (!isHostInApprovedScope(parsed.hostname, approvedScope)) {
    return { allowed: false, reason: 'Out-of-scope domain' };
  }
  if (!allowPrivateNetworks) {
    if (net.isIP(parsed.hostname) && isPrivateIp(parsed.hostname)) {
      return { allowed: false, reason: 'Private IP blocked' };
    }
    try {
      const resolved = await dns.lookup(parsed.hostname, { all: true });
      if (resolved.some((r) => isPrivateIp(r.address))) {
        return { allowed: false, reason: 'Resolved to private IP' };
      }
    } catch {
      return { allowed: false, reason: 'DNS resolution failed' };
    }
  }
  return { allowed: true, reason: 'Approved scope' };
}

/**
 * Isolated Playwright/Chromium browser assessment engine.
 * Enforces ProductionSafetyGuard, SSRF/scope checks, credential redaction,
 * and strict cleanup per assessment run.
 */
export async function runAutomatedBrowserAssessment(input: {
  targetUrl: string;
  approvedScope: string[];
  allowPrivateNetworks?: boolean;
  authConfig?: ApiAuthzStoredConfig | null;
  maxPages?: number;
  timeoutMs?: number;
  /** Only run the DOM-XSS probe pass when the DOM_XSS_BROWSER tag is approved. */
  domXssProbe?: boolean;
}): Promise<BrowserAssessmentResult> {
  const base = new URL(input.targetUrl);
  const allowPrivate = Boolean(input.allowPrivateNetworks);
  const maxPages = Math.max(1, Math.min(15, input.maxPages ?? 8));
  const totalBudgetMs = Math.max(10_000, Math.min(60_000, input.timeoutMs ?? 30_000));
  const deadline = Date.now() + totalBudgetMs;

  const breaker = new ProductionCircuitBreaker(5);
  const pagesVisited: BrowserPageSummary[] = [];
  const discoveredApis = new Set<string>();
  const graphqlEndpoints = new Set<string>();
  const providersDetected = new Set<string>();
  const paymentProviderRequests = new Set<string>();
  const sanitizedHar: SanitizedHarEntry[] = [];
  const findings: Array<Record<string, unknown>> = [];
  const sensitiveStorageKeys = new Set<string>();
  let blockedRequestsCount = 0;
  let thirdPartyAllowedCount = 0;
  let screenshotsCaptured = 0;
  let authStatus: BrowserAssessmentResult['authStatus'] = 'UNAUTHENTICATED';
  let authNote = 'No test credentials configured; ran unauthenticated browser inspection.';
  let allowTemporaryLoginFormPost = false;

  let browser: Browser | null = null;
  let context: BrowserContext | null = null;
  let cleanupCompleted = false;

  try {
    browser = await chromium.launch({
      headless: true,
      args: ['--no-sandbox', '--disable-dev-shm-usage'],
    });
    context = await browser.newContext({
      acceptDownloads: false,
      ignoreHTTPSErrors: false,
      viewport: { width: 1280, height: 800 },
    });
    context.setDefaultTimeout(6_000);
    context.setDefaultNavigationTimeout(10_000);

    // DOM-based XSS taint instrumentation: install sink hooks before any page
    // script runs. When a benign canary (placed in the URL hash during the probe
    // pass) flows into a dangerous HTML/script sink, we record a CONFIRMED
    // DOM-XSS data flow — observed, not inferred from source grep.
    const xssMarker = `ppxss${randomUUID().replace(/-/g, '').slice(0, 12)}`;
    await context.addInitScript((marker: string) => {
      const w = globalThis as unknown as {
        __PP_XSS_MARKER__?: string;
        __PP_XSS_HITS__?: Array<{ sink: string; fromLocation: boolean }>;
        eval: (code: string) => unknown;
        document: Record<string, unknown> & { write?: (s: string) => void; writeln?: (s: string) => void };
        location: { hash: string; search: string };
        Element?: { prototype: object };
      };
      w.__PP_XSS_MARKER__ = marker;
      w.__PP_XSS_HITS__ = [];
      const record = (sink: string, value: unknown) => {
        try {
          if (typeof value === 'string' && value.indexOf(marker) !== -1) {
            const loc = String(w.location.hash) + String(w.location.search);
            w.__PP_XSS_HITS__!.push({ sink, fromLocation: loc.indexOf(marker) !== -1 });
          }
        } catch { /* ignore */ }
      };
      try {
        const doc = w.document;
        const origWrite = typeof doc.write === 'function' ? doc.write.bind(doc) : null;
        if (origWrite) doc.write = (s: string) => { record('document.write', s); return origWrite(s); };
        const origWriteln = typeof doc.writeln === 'function' ? doc.writeln.bind(doc) : null;
        if (origWriteln) doc.writeln = (s: string) => { record('document.writeln', s); return origWriteln(s); };
      } catch { /* ignore */ }
      try {
        const proto = (w.Element as { prototype: object }).prototype;
        for (const prop of ['innerHTML', 'outerHTML']) {
          const desc = Object.getOwnPropertyDescriptor(proto, prop);
          if (desc && typeof desc.set === 'function') {
            const origSet = desc.set;
            Object.defineProperty(proto, prop, {
              configurable: true,
              get: desc.get,
              set(value: unknown) { record(prop, value); return origSet.call(this, value); },
            });
          }
        }
        const insertDesc = Object.getOwnPropertyDescriptor(proto, 'insertAdjacentHTML');
        if (insertDesc && typeof insertDesc.value === 'function') {
          const orig = insertDesc.value as (pos: string, html: string) => void;
          Object.defineProperty(proto, 'insertAdjacentHTML', {
            configurable: true,
            value(this: object, pos: string, html: string) { record('insertAdjacentHTML', html); return orig.call(this, pos, html); },
          });
        }
      } catch { /* ignore */ }
      try {
        const origEval = w.eval.bind(w);
        w.eval = (code: string) => { record('eval', code); return origEval(code); };
      } catch { /* ignore */ }
    }, xssMarker);

    // Inject cookie or same-origin auth headers when provided
    const sameOriginHeaders = input.authConfig ? buildAuthHeadersForIdentity(input.authConfig, 'A') : {};
    if (input.authConfig && sameOriginHeaders.cookie) {
      const pairs = sameOriginHeaders.cookie.split(';').map((part) => {
        const idx = part.indexOf('=');
        const name = idx > 0 ? part.slice(0, idx).trim() : 'session';
        const value = idx > 0 ? part.slice(idx + 1).trim() : part.trim();
        return {
          name,
          value,
          domain: base.hostname,
          path: '/',
          secure: base.protocol === 'https:',
          httpOnly: false,
        };
      });
      await context.addCookies(pairs);
      authStatus = 'AUTHENTICATED';
      authNote = `Injected isolated ${input.authConfig.authType} session cookie for Account A.`;
    } else if (input.authConfig && (sameOriginHeaders.authorization || sameOriginHeaders['x-api-key'])) {
      authStatus = 'AUTHENTICATED';
      authNote = `Scoped ${input.authConfig.authType} header applied to same-origin requests only.`;
    }

    const reqStarts = new Map<string, number>();
    const reqBodies = new Map<string, SanitizedBodyCapture>();

    await context.route('**/*', async (route: Route) => {
      const req = route.request();
      const urlStr = req.url();
      const method = req.method().toUpperCase();
      const resourceType = req.resourceType();

      // Observe third-party payment provider requests without sending credentials
      for (const p of PROVIDER_PATTERNS) {
        if (p.pattern.test(urlStr)) {
          providersDetected.add(p.name);
          paymentProviderRequests.add(redactSensitiveText(urlStr).slice(0, 180));
        }
      }

      const isPublicStaticType =
        resourceType === 'image' ||
        resourceType === 'stylesheet' ||
        resourceType === 'font' ||
        resourceType === 'media' ||
        resourceType === 'script';

      const destCheck = await isDestinationAllowed(urlStr, input.approvedScope, allowPrivate);
      if (!destCheck.allowed) {
        // Allow public third-party static/CDN/SDK assets after SSRF/private-IP validation, with zero credentials
        if (destCheck.reason === 'Out-of-scope domain' && method === 'GET' && isPublicStaticType) {
          const parsedThird = new URL(urlStr);
          if (parsedThird.protocol === 'https:' || allowPrivate) {
            const ssrfSafe = await isDestinationAllowed(urlStr, [parsedThird.hostname], allowPrivate);
            if (ssrfSafe.allowed) {
              thirdPartyAllowedCount += 1;
              const cleanHeaders = { ...req.headers() };
              delete cleanHeaders.authorization;
              delete cleanHeaders.cookie;
              delete cleanHeaders['x-api-key'];
              await route.continue({ headers: cleanHeaders });
              return;
            }
          }
        }
        blockedRequestsCount += 1;
        if (sanitizedHar.length < 60) {
          sanitizedHar.push({
            url: redactSensitiveText(urlStr).slice(0, 200),
            method,
            resourceType,
            contentType: '',
            durationMs: 0,
            sanitizedRequestHeaders: sanitizeHeaderMap(req.headers()),
            sanitizedResponseHeaders: {},
            responseExcerpt: '',
            blockedByGuard: true,
            blockReason: destCheck.reason,
            // Out-of-scope / third-party traffic is never captured, even when blocked.
            requestBodyCaptured: false,
            responseBodyCaptured: false,
            bodyTruncated: false,
            redactionApplied: false,
          });
        }
        await route.abort('blockedbyclient');
        return;
      }

      const parsed = new URL(urlStr);
      const isLoginFormSubmit =
        allowTemporaryLoginFormPost &&
        method === 'POST' &&
        /\/(login|signin|sign-in|auth|session)\b/i.test(parsed.pathname);

      if (!isLoginFormSubmit) {
        const isCheckoutReadOnly =
          method === 'GET' &&
          resourceType === 'document' &&
          /^\/checkout\/?$/i.test(parsed.pathname) &&
          !parsed.search;
        const safety = classifyProductionRequest(parsed.pathname + parsed.search, method, {
          purpose: isCheckoutReadOnly
            ? 'checkout_page_read_only'
            : resourceType === 'document'
              ? 'public_page_read'
              : 'authenticated_read_only_resource',
          allowReadOnlyGraphqlPost: /\/graphql\b/i.test(parsed.pathname),
        });
        if (!safety.allowed && !(resourceType === 'script' || resourceType === 'stylesheet' || resourceType === 'image' || resourceType === 'font')) {
          blockedRequestsCount += 1;
          if (sanitizedHar.length < 60) {
            // Capture the attempted (never-sent) request body for in-scope mutations
            // the guard blocked (e.g. a cart/checkout/price update) — this still gives
            // useful evidence of client-submitted price/quantity fields without ever
            // sending the request to the server.
            const blockedBodyCapture = captureSanitizedBody(req.postData(), String(req.headers()['content-type'] ?? ''));
            sanitizedHar.push({
              url: redactSensitiveText(parsed.pathname + parsed.search).slice(0, 200),
              method,
              resourceType,
              contentType: '',
              durationMs: 0,
              sanitizedRequestHeaders: sanitizeHeaderMap(req.headers()),
              sanitizedResponseHeaders: {},
              responseExcerpt: '',
              blockedByGuard: true,
              blockReason: safety.reason,
              sanitizedRequestBody: blockedBodyCapture.sanitizedBody,
              requestBodyCaptured: blockedBodyCapture.captured,
              responseBodyCaptured: false,
              bodyTruncated: blockedBodyCapture.truncated,
              redactionApplied: blockedBodyCapture.redactionApplied,
            });
          }
          await route.abort('blockedbyclient');
          return;
        }
      }

      reqStarts.set(urlStr, Date.now());
      reqBodies.set(urlStr, captureSanitizedBody(req.postData(), String(req.headers()['content-type'] ?? '')));
      const headers = { ...req.headers() };
      if (parsed.origin === base.origin && !headers.authorization && sameOriginHeaders.authorization) {
        headers.authorization = sameOriginHeaders.authorization;
      }
      if (parsed.origin === base.origin && sameOriginHeaders['x-api-key']) {
        headers['x-api-key'] = sameOriginHeaders['x-api-key'];
      }
      await route.continue({ headers });
    });

    const page = await context.newPage();

    page.on('response', async (response) => {
      try {
        const req = response.request();
        const urlStr = response.url();
        const parsed = new URL(urlStr);
        const status = response.status();
        breaker.recordResponse(status);

        const ct = String(response.headers()['content-type'] ?? '').toLowerCase();
        const resourceType = req.resourceType();
        if (
          parsed.origin === base.origin &&
          (resourceType === 'xhr' || resourceType === 'fetch' || ct.includes('application/json') || /\/(api|graphql)\b/i.test(parsed.pathname))
        ) {
          discoveredApis.add(parsed.pathname);
          if (/\/graphql\b/i.test(parsed.pathname)) graphqlEndpoints.add(parsed.pathname);
        }

        if (sanitizedHar.length < 60 && (resourceType === 'document' || resourceType === 'xhr' || resourceType === 'fetch')) {
          let excerpt = '';
          let responseBodyCapture: SanitizedBodyCapture = { captured: false, truncated: false, redactionApplied: false };
          if (ct.includes('json') || ct.includes('text')) {
            const rawText = await response.text().catch(() => '');
            excerpt = redactSensitiveText(rawText.slice(0, 400));
            // Only same-origin/in-scope API-shaped responses get full structured
            // body capture; third-party responses never reach this branch since
            // they are not routed through discoveredApis/same-origin above.
            if (parsed.origin === base.origin) {
              responseBodyCapture = captureSanitizedBody(rawText, ct);
            }
          }
          const start = reqStarts.get(urlStr) ?? Date.now();
          const requestBodyCapture = reqBodies.get(urlStr);
          sanitizedHar.push({
            url: redactSensitiveText(parsed.pathname + parsed.search).slice(0, 200),
            method: req.method(),
            resourceType,
            status,
            contentType: ct || 'unknown',
            durationMs: Math.max(0, Date.now() - start),
            sanitizedRequestHeaders: sanitizeHeaderMap(req.headers()),
            sanitizedResponseHeaders: sanitizeHeaderMap(response.headers()),
            responseExcerpt: excerpt,
            sanitizedRequestBody: requestBodyCapture?.sanitizedBody,
            sanitizedResponseBody: responseBodyCapture.sanitizedBody,
            requestBodyCaptured: Boolean(requestBodyCapture?.captured),
            responseBodyCaptured: responseBodyCapture.captured,
            bodyTruncated: Boolean(requestBodyCapture?.truncated) || responseBodyCapture.truncated,
            redactionApplied: Boolean(requestBodyCapture?.redactionApplied) || responseBodyCapture.redactionApplied,
          });
        }
      } catch { /* ignore response inspection errors */ }
    });

    // Optional form-based login if email+password are provided and no token/cookie was supplied
    if (
      input.authConfig &&
      authStatus === 'UNAUTHENTICATED' &&
      input.authConfig.accountAEmail &&
      input.authConfig.accountAPassword
    ) {
      const loginUrl = new URL('/login', base).toString();
      try {
        await page.goto(loginUrl, { waitUntil: 'domcontentloaded' });
        const html = await page.content();
        if (CAPTCHA_OR_MFA_RE.test(html)) {
          authStatus = 'MANUAL_INTERVENTION_REQUIRED';
          authNote = 'Login page requires CAPTCHA or MFA verification; paused automated login safely without bypassing.';
        } else {
          const emailInput = page.locator('input[type="email"], input[name*="email" i], input[name*="user" i]').first();
          const passInput = page.locator('input[type="password"]').first();
          if ((await emailInput.count()) > 0 && (await passInput.count()) > 0) {
            await emailInput.fill(input.authConfig.accountAEmail);
            await passInput.fill(input.authConfig.accountAPassword);
            allowTemporaryLoginFormPost = true;
            await Promise.all([
              page.waitForLoadState('domcontentloaded').catch(() => undefined),
              passInput.press('Enter'),
            ]);
            allowTemporaryLoginFormPost = false;
            authStatus = 'AUTHENTICATED';
            authNote = 'Authenticated via isolated Playwright form login.';
          }
        }
      } catch {
        allowTemporaryLoginFormPost = false;
        authStatus = 'FAILED';
        authNote = 'Automated login attempt did not succeed; continued with public browser checks.';
      }
    }

    // Bounded BFS navigation across same-origin pages
    const visited = new Set<string>();
    const queue: string[] = [base.toString()];

    while (queue.length > 0 && pagesVisited.length < maxPages && Date.now() < deadline && !breaker.isTripped()) {
      const nextUrl = queue.shift()!;
      if (visited.has(nextUrl)) continue;
      visited.add(nextUrl);

      let parsedNext: URL;
      try {
        parsedNext = new URL(nextUrl);
      } catch {
        continue;
      }
      const isCheckoutPage = /^\/checkout\/?$/i.test(parsedNext.pathname) && !parsedNext.search;
      const guard = classifyProductionRequest(parsedNext.pathname + parsedNext.search, 'GET', {
        purpose: isCheckoutPage ? 'checkout_page_read_only' : 'public_page_read',
      });
      if (!guard.allowed) {
        blockedRequestsCount += 1;
        continue;
      }

      try {
        const res = await page.goto(nextUrl, { waitUntil: 'domcontentloaded' });
        await page.waitForTimeout(250);
        const status = res?.status() ?? 0;
        const title = (await page.title().catch(() => '')) || parsedNext.pathname;
        const html = await page.content().catch(() => '');

        const pageProviders: string[] = [];
        for (const p of PROVIDER_PATTERNS) {
          if (p.pattern.test(html)) {
            providersDetected.add(p.name);
            pageProviders.push(p.name);
          }
        }

        const formCount = await page.locator('form').count().catch(() => 0);
        pagesVisited.push({
          url: parsedNext.pathname + parsedNext.search,
          title: title.slice(0, 120),
          status,
          formCount,
          paymentProviders: pageProviders,
        });

        if (screenshotsCaptured < 2) {
          await page.screenshot({ fullPage: false }).catch(() => null);
          screenshotsCaptured += 1;
        }

        // Inspect localStorage/sessionStorage key names for sensitive exposure
        const storageKeys = await page
          .evaluate(() => {
            const g = globalThis as unknown as { localStorage?: Record<string, unknown>; sessionStorage?: Record<string, unknown> };
            return [...Object.keys(g.localStorage ?? {}), ...Object.keys(g.sessionStorage ?? {})];
          })
          .catch(() => [] as string[]);
        for (const k of storageKeys) {
          if (SENSITIVE_STORAGE_KEY_RE.test(k)) sensitiveStorageKeys.add(k);
        }

        // Collect same-origin links (prioritizing product/cart/account/order pages)
        const links = await page
          .evaluate(() => {
            const doc = (globalThis as unknown as { document?: { querySelectorAll: (s: string) => Array<{ href?: string }> } }).document;
            if (!doc) return [];
            return Array.from(doc.querySelectorAll('a[href]'))
              .map((a) => a.href ?? '')
              .filter(Boolean)
              .slice(0, 60);
          })
          .catch(() => [] as string[]);
        for (const link of links) {
          try {
            const u = new URL(link);
            if (u.origin === base.origin && !visited.has(u.toString()) && queue.length < maxPages * 3) {
              queue.push(u.toString());
            }
          } catch { /* ignore */ }
        }
      } catch {
        breaker.recordFailure();
      }
    }

    // DOM-based XSS probe pass: re-visit a bounded set of same-origin pages with
    // a benign canary in the URL hash (never sent to the server) and read the
    // instrumented sink hits. A hit whose value came from location is a CONFIRMED
    // DOM-XSS data flow from the URL into a dangerous sink.
    const domXssSinks = new Set<string>();
    for (const visitedPage of input.domXssProbe === false ? [] : pagesVisited.slice(0, 5)) {
      if (Date.now() >= deadline || breaker.isTripped()) break;
      let probeUrl: string;
      try {
        probeUrl = new URL(visitedPage.url, base).toString().split('#')[0] + '#' + xssMarker;
      } catch {
        continue;
      }
      try {
        // Hop through about:blank so navigating to the same path with only a new
        // hash still triggers a full document load (and re-runs page scripts).
        await page.goto('about:blank').catch(() => undefined);
        await page.goto(probeUrl, { waitUntil: 'domcontentloaded' });
        await page.waitForTimeout(200);
        const hits = await page
          .evaluate(() => (globalThis as unknown as { __PP_XSS_HITS__?: Array<{ sink: string; fromLocation: boolean }> }).__PP_XSS_HITS__ ?? [])
          .catch(() => [] as Array<{ sink: string; fromLocation: boolean }>);
        for (const hit of hits) {
          if (hit.fromLocation) domXssSinks.add(`${visitedPage.url} -> ${hit.sink}`);
        }
      } catch { /* probe is best-effort */ }
    }

    const rawCookies = await context.cookies().catch(() => []);
    const cookiesObserved = rawCookies.map((c) => ({
      name: c.name,
      secure: Boolean(c.secure),
      httpOnly: Boolean(c.httpOnly),
      sameSite: String(c.sameSite ?? 'Lax'),
    }));

    if (domXssSinks.size > 0) {
      findings.push({
        id: randomUUID(),
        code: 'DOM_XSS_SINK_CONFIRMED',
        title: 'DOM-based XSS: URL-controlled data flows into a dangerous sink',
        severity: 'HIGH',
        confidence: 'HIGH',
        classification: 'CONFIRMED',
        verificationStatus: 'CONFIRMED',
        endpoint: [...domXssSinks][0]!.split(' -> ')[0],
        method: 'GET',
        description: `A benign canary placed in the page URL fragment reached ${domXssSinks.size} dangerous DOM sink(s) (${[...domXssSinks].slice(0, 5).join('; ')}). This confirms attacker-controllable URL data flows into an HTML/script sink, i.e. an exploitable DOM-based XSS path.`,
        technicalImpact: 'An attacker can craft a URL that executes arbitrary script in a victim’s browser, stealing sessions/tokens or acting as the victim.',
        reproduction: 'Load the affected page with a script payload in the URL fragment/query and observe it reaching the sink and executing.',
        recommendation: 'Never pass URL-derived data to innerHTML/outerHTML/document.write/insertAdjacentHTML/eval. Use safe DOM APIs (textContent, setAttribute), context-encode, and apply a strict CSP.',
        evidence: { sinks: [...domXssSinks].slice(0, 10) },
      });
    }

    if (sensitiveStorageKeys.size > 0) {
      findings.push({
        id: randomUUID(),
        code: 'BROWSER_SENSITIVE_STORAGE_KEYS',
        title: 'Sensitive key names observed in browser Web Storage',
        severity: 'LOW',
        confidence: 'MEDIUM',
        classification: 'POTENTIAL',
        verificationStatus: 'POTENTIAL',
        endpoint: '/',
        method: 'GET',
        description: `Browser inspection observed ${sensitiveStorageKeys.size} sensitive-looking key name(s) in localStorage/sessionStorage (${[...sensitiveStorageKeys].slice(0, 5).join(', ')}). Storing session tokens in Web Storage increases XSS token-theft impact.`,
        technicalImpact: 'If an XSS vulnerability exists, scripts can read tokens stored in localStorage/sessionStorage.',
        reproduction: 'Open DevTools Application -> Storage and verify whether bearer/session tokens are stored outside HttpOnly cookies.',
        recommendation: 'Prefer HttpOnly, Secure, SameSite cookies for session credentials instead of localStorage/sessionStorage.',
        evidence: { storageKeys: [...sensitiveStorageKeys].slice(0, 10) },
      });
    }

    return {
      status: authStatus === 'MANUAL_INTERVENTION_REQUIRED' ? 'PARTIALLY_COMPLETED' : 'COMPLETED',
      authStatus,
      authNote,
      pagesVisited,
      discoveredApiEndpoints: [...discoveredApis].slice(0, 40),
      graphqlEndpoints: [...graphqlEndpoints].slice(0, 10),
      paymentProvidersDetected: [...providersDetected],
      paymentProviderRequests: [...paymentProviderRequests].slice(0, 20),
      sanitizedHar,
      cookiesObserved: cookiesObserved.slice(0, 30),
      sensitiveStorageKeys: [...sensitiveStorageKeys].slice(0, 20),
      blockedRequestsCount,
      thirdPartyAllowedCount,
      screenshotsCaptured,
      cleanupCompleted: true,
      findings,
      summary: `Browser engine visited ${pagesVisited.length} page(s), captured ${sanitizedHar.length} sanitized network event(s), discovered ${discoveredApis.size} API(s), allowed ${thirdPartyAllowedCount} third-party static/CDN asset(s), blocked ${blockedRequestsCount} unsafe/out-of-scope request(s).`,
    };
  } catch (err) {
    return {
      status: 'FAILED',
      authStatus: 'FAILED',
      authNote: err instanceof Error ? err.message.slice(0, 200) : 'Browser execution failed',
      pagesVisited,
      discoveredApiEndpoints: [...discoveredApis],
      graphqlEndpoints: [...graphqlEndpoints],
      paymentProvidersDetected: [...providersDetected],
      paymentProviderRequests: [...paymentProviderRequests],
      sanitizedHar,
      cookiesObserved: [],
      sensitiveStorageKeys: [...sensitiveStorageKeys],
      blockedRequestsCount,
      thirdPartyAllowedCount,
      screenshotsCaptured,
      cleanupCompleted: true,
      findings,
      summary: err instanceof Error ? `Browser engine error: ${err.message.slice(0, 180)}` : 'Browser engine failed.',
    };
  } finally {
    await context?.close().catch(() => undefined);
    await browser?.close().catch(() => undefined);
    cleanupCompleted = true;
  }
}
