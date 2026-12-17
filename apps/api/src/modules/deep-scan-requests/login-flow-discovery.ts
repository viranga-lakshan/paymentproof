import { chromium, type Browser, type Route } from 'playwright';
import { CAPTCHA_OR_MFA_RE, isDestinationAllowed } from './browser-engine';
import { assertSafeProductionRequest } from './production-safety-guard';

export interface LoginDiscoveryResult {
  success: boolean;
  loginPath?: string;
  loginEmailField?: string;
  loginPasswordField?: string;
  loginTokenJsonPath?: string;
  loginTokenHeaderName?: string;
  cookieBased?: boolean;
  triedPages?: string[];
  error?: string;
}

const LOGIN_PATH_CANDIDATES = [
  '/login',
  '/signin',
  '/sign-in',
  '/account/login',
  '/auth/login',
  '/user/login',
  '/customer/login',
  '/api/auth/login',
];

/** Must match the exemption browser-engine.ts grants a form-submitted login POST. */
const LOGIN_FORM_POST_RE = /\/(login|signin|sign-in|auth|session)\b/i;

function looksLikeToken(value: unknown): value is string {
  return typeof value === 'string' && value.length >= 16 && !/\s/.test(value);
}

/** Depth-first search for the first plausible token value, dot-path to it. */
function findTokenJsonPath(value: unknown, path = '', depth = 0): string | undefined {
  if (depth > 4 || value === null || typeof value !== 'object') return undefined;
  const entries = Object.entries(value as Record<string, unknown>);
  // Prefer an explicitly-named token/jwt/auth/session key first.
  for (const [key, v] of entries) {
    const keyPath = path ? `${path}.${key}` : key;
    if (looksLikeToken(v) && /token|jwt|access|session|auth/i.test(key)) return keyPath;
  }
  for (const [key, v] of entries) {
    const keyPath = path ? `${path}.${key}` : key;
    if (looksLikeToken(v)) return keyPath;
    if (v && typeof v === 'object') {
      const nested = findTokenJsonPath(v, keyPath, depth + 1);
      if (nested) return nested;
    }
  }
  return undefined;
}

/**
 * Automates exactly what a human tester does by hand with DevTools: log in
 * through the site's own login page with the operator's test account, capture
 * the underlying API call the form submission makes, and read off its path,
 * field names and where the token/cookie comes back — for any website, since
 * nothing here assumes a particular login shape in advance.
 */
export async function discoverLoginFlow(input: {
  baseUrl: string;
  approvedScope: string[];
  email: string;
  password: string;
  allowPrivateNetworks?: boolean;
  loginPageHint?: string;
  timeoutMs?: number;
}): Promise<LoginDiscoveryResult> {
  let base: URL;
  try {
    base = new URL(input.baseUrl);
  } catch {
    return { success: false, error: 'Target website URL is invalid.' };
  }
  const allowPrivate = Boolean(input.allowPrivateNetworks);
  const deadline = Date.now() + Math.max(8_000, Math.min(30_000, input.timeoutMs ?? 20_000));
  const candidatePaths = input.loginPageHint ? [input.loginPageHint, ...LOGIN_PATH_CANDIDATES] : LOGIN_PATH_CANDIDATES;
  const triedPages: string[] = [];

  let browser: Browser | null = null;
  const state: {
    captured: { url: URL; postData: string | null; contentType: string } | null;
    capturedResponse: { headers: Record<string, string>; bodyText: string } | null;
  } = { captured: null, capturedResponse: null };

  try {
    browser = await chromium.launch({ headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] });
    const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    context.setDefaultTimeout(6_000);
    context.setDefaultNavigationTimeout(10_000);

    await context.route('**/*', async (route: Route) => {
      const req = route.request();
      const urlStr = req.url();
      let parsed: URL;
      try {
        parsed = new URL(urlStr);
      } catch {
        await route.abort('blockedbyclient');
        return;
      }
      const method = req.method().toUpperCase();
      const destCheck = await isDestinationAllowed(urlStr, input.approvedScope, allowPrivate);
      if (!destCheck.allowed) {
        await route.abort('blockedbyclient');
        return;
      }

      const isLoginFormSubmit = method === 'POST' && LOGIN_FORM_POST_RE.test(parsed.pathname);
      if (isLoginFormSubmit) {
        try {
          assertSafeProductionRequest(parsed.pathname + parsed.search, 'POST', { purpose: 'test_account_login' });
        } catch {
          await route.abort('blockedbyclient');
          return;
        }
        if (!state.captured) {
          state.captured = { url: parsed, postData: req.postData(), contentType: String(req.headers()['content-type'] ?? '') };
        }
        await route.continue();
        return;
      }

      const resourceType = req.resourceType();
      const isReadableAsset = ['document', 'script', 'stylesheet', 'image', 'font', 'xhr', 'fetch'].includes(resourceType);
      if (method !== 'GET' || !isReadableAsset) {
        await route.abort('blockedbyclient');
        return;
      }
      await route.continue();
    });

    const page = await context.newPage();
    page.on('response', async (response) => {
      if (!state.captured || state.capturedResponse) return;
      if (response.url() !== state.captured.url.toString()) return;
      let bodyText = '';
      try {
        bodyText = await response.text();
      } catch {
        /* ignore */
      }
      state.capturedResponse = { headers: response.headers(), bodyText };
    });

    // Playwright's response.headers() strips Set-Cookie entirely, so the only
    // reliable way to detect a cookie-based session is to diff the browser's
    // actual cookie jar before and after the login attempt.
    const cookieNamesBefore = new Set((await context.cookies()).map((c) => c.name));

    for (const candidate of candidatePaths) {
      if (Date.now() >= deadline) break;
      let loginUrl: URL;
      try {
        loginUrl = new URL(candidate, base);
      } catch {
        continue;
      }
      if (loginUrl.origin !== base.origin) continue;
      triedPages.push(loginUrl.pathname);

      try {
        await page.goto(loginUrl.toString(), { waitUntil: 'domcontentloaded' });
      } catch {
        continue;
      }
      const html = await page.content().catch(() => '');
      if (CAPTCHA_OR_MFA_RE.test(html)) continue;

      const emailInput = page.locator('input[type="email"], input[name*="email" i], input[name*="user" i], input[autocomplete="username"]').first();
      const passInput = page.locator('input[type="password"]').first();
      if ((await emailInput.count().catch(() => 0)) === 0 || (await passInput.count().catch(() => 0)) === 0) continue;

      try {
        await emailInput.fill(input.email);
        await passInput.fill(input.password);
        await Promise.all([
          page.waitForResponse((r) => state.captured !== null && r.url() === state.captured.url.toString(), { timeout: 6_000 }).catch(() => null),
          passInput.press('Enter'),
        ]);
        // waitForResponse resolves as soon as the event fires, which races our
        // own `page.on('response')` listener's async body (reading the response
        // text) — give that listener a bounded moment to actually finish.
        const grace = Date.now() + 1_500;
        while (state.captured && !state.capturedResponse && Date.now() < grace) {
          await new Promise((resolve) => setTimeout(resolve, 50));
        }
      } catch {
        /* this page didn't work out; try the next candidate */
      }

      if (state.captured) break;
    }

    if (!state.captured) {
      return { success: false, error: 'Could not find and submit a login form on any common login path.', triedPages };
    }

    let loginEmailField: string | undefined;
    let loginPasswordField: string | undefined;
    const body: { postData: string | null; contentType: string } = state.captured;
    if (body.postData) {
      if (body.contentType.includes('json')) {
        try {
          const bodyObj = JSON.parse(body.postData) as Record<string, unknown>;
          for (const [key, value] of Object.entries(bodyObj)) {
            if (value === input.email) loginEmailField = key;
            if (value === input.password) loginPasswordField = key;
          }
        } catch {
          /* not a JSON body */
        }
      } else {
        try {
          const params = new URLSearchParams(body.postData);
          for (const [key, value] of params.entries()) {
            if (value === input.email) loginEmailField = key;
            if (value === input.password) loginPasswordField = key;
          }
        } catch {
          /* not form-encoded either */
        }
      }
    }

    let loginTokenJsonPath: string | undefined;
    let loginTokenHeaderName: string | undefined;
    let cookieBased = false;
    if (state.capturedResponse) {
      const resp = state.capturedResponse;
      const headerCandidates = ['x-auth-token', 'x-access-token', 'x-session-token'];
      for (const h of headerCandidates) {
        if (resp.headers[h]) {
          loginTokenHeaderName = h;
          break;
        }
      }
      if (!loginTokenHeaderName && resp.bodyText) {
        try {
          const parsedBody = JSON.parse(resp.bodyText) as unknown;
          loginTokenJsonPath = findTokenJsonPath(parsedBody);
        } catch {
          /* non-JSON response */
        }
      }
    }

    if (!loginTokenHeaderName && !loginTokenJsonPath) {
      const cookieNamesAfter = (await context.cookies()).map((c) => c.name);
      cookieBased = cookieNamesAfter.some((name) => !cookieNamesBefore.has(name));
    }

    return {
      success: true,
      loginPath: state.captured.url.pathname,
      loginEmailField,
      loginPasswordField,
      loginTokenJsonPath,
      loginTokenHeaderName,
      cookieBased,
      triedPages,
    };
  } catch (err) {
    return { success: false, error: err instanceof Error ? err.message.slice(0, 240) : 'Login discovery failed.', triedPages };
  } finally {
    await browser?.close().catch(() => undefined);
  }
}
