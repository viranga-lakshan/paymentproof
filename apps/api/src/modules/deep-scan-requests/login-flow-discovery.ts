import { chromium, type Browser, type Route } from 'playwright';
import { CAPTCHA_OR_MFA_RE, isDestinationAllowed } from './browser-engine';
import { assertSafeProductionRequest } from './production-safety-guard';

export interface LoginDiscoveryResult {
  success: boolean;
  /** Relative path for same-site logins, absolute URL when login happens on another host (e.g. an identity provider). */
  loginPath?: string;
  loginEmailField?: string;
  loginPasswordField?: string;
  loginTokenJsonPath?: string;
  loginTokenHeaderName?: string;
  loginHeaders?: Record<string, string>;
  loginBodyTemplate?: string;
  loginTokenUse?: 'bearer';
  cookieBased?: boolean;
  triedPages?: string[];
  error?: string;
}

const LOGIN_PATH_CANDIDATES = [
  '/login',
  '/log-in',
  '/signin',
  '/sign-in',
  '/account/login',
  '/auth/login',
  '/user/login',
  '/users/sign_in',
  '/customer/login',
  '/account',
  '/api/auth/login',
];

/** Hosted identity providers many sites delegate sign-in to; a login POST to these is the site's real login API. */
const IDP_HOST_RE =
  /(^|\.)(cognito-idp\.[a-z0-9-]+\.amazonaws\.com|auth0\.com|okta\.com|oktapreview\.com|identitytoolkit\.googleapis\.com|securetoken\.googleapis\.com|b2clogin\.com|clerk\.accounts\.dev|login\.microsoftonline\.com|onelogin\.com)$/i;

export function isIdentityProviderHost(hostname: string): boolean {
  return IDP_HOST_RE.test(hostname);
}

const EMAIL_INPUT = 'input[type="email"], input[name*="email" i], input[name*="user" i], input[autocomplete="username"]';
const PASSWORD_INPUT = 'input[type="password"]';
const CONTINUE_BUTTON = /^(continue|next|sign in|log in|login|submit)$/i;
const CAPTURED_REQUEST_HEADERS = ['content-type', 'x-amz-target', 'x-amz-user-agent'];

function looksLikeToken(value: unknown): value is string {
  return typeof value === 'string' && value.length >= 16 && !/\s/.test(value);
}

/** Every token-looking string leaf of a JSON value with its dot-path. */
function collectTokenLeaves(value: unknown, path = '', depth = 0, out: Array<{ path: string; value: string }> = []) {
  if (depth > 4 || value === null || typeof value !== 'object') return out;
  for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
    const keyPath = path ? `${path}.${key}` : key;
    if (looksLikeToken(v)) out.push({ path: keyPath, value: v });
    else if (v && typeof v === 'object') collectTokenLeaves(v, keyPath, depth + 1, out);
  }
  return out;
}

/** First plausible token value, preferring keys that are named like one. */
function findTokenJsonPath(value: unknown): string | undefined {
  const leaves = collectTokenLeaves(value);
  return (leaves.find((l) => /token|jwt|access|session|auth/i.test(l.path.split('.').pop() ?? '')) ?? leaves[0])?.path;
}

function carriesPassword(postData: string | null | undefined, password: string): boolean {
  if (!postData) return false;
  return [password, JSON.stringify(password).slice(1, -1), encodeURIComponent(password), new URLSearchParams({ p: password }).toString().slice(2)].some(
    (variant) => variant.length > 0 && postData.includes(variant),
  );
}

/** Rebuilds a captured login body with the credentials swapped for {{email}}/{{password}} placeholders. */
function templatizeBody(postData: string, contentType: string, email: string, password: string) {
  let emailField: string | undefined;
  let passwordField: string | undefined;
  if (contentType.includes('json')) {
    try {
      const walk = (node: unknown): unknown => {
        if (Array.isArray(node)) return node.map(walk);
        if (node && typeof node === 'object') {
          const next: Record<string, unknown> = {};
          for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
            if (v === email) {
              emailField = k;
              next[k] = '{{email}}';
            } else if (v === password) {
              passwordField = k;
              next[k] = '{{password}}';
            } else next[k] = walk(v);
          }
          return next;
        }
        return node;
      };
      return { template: JSON.stringify(walk(JSON.parse(postData))), emailField, passwordField };
    } catch {
      return {};
    }
  }
  try {
    const pairs: string[] = [];
    for (const [k, v] of new URLSearchParams(postData).entries()) {
      if (v === email) {
        emailField = k;
        pairs.push(`${encodeURIComponent(k)}={{email}}`);
      } else if (v === password) {
        passwordField = k;
        pairs.push(`${encodeURIComponent(k)}={{password}}`);
      } else pairs.push(`${encodeURIComponent(k)}=${encodeURIComponent(v)}`);
    }
    return { template: pairs.join('&'), emailField, passwordField };
  } catch {
    return {};
  }
}

/**
 * Automates exactly what a human tester does by hand with DevTools: log in
 * through the site's own login page with the operator's test account (one-page
 * or "email, continue, then password" flows), capture the underlying API call
 * the form submission makes — even when it goes to a hosted identity provider —
 * and read off its shape plus where and how the token is used afterwards.
 * Nothing here assumes a particular site's login shape in advance.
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
  const deadline = Date.now() + Math.max(8_000, Math.min(20_000, input.timeoutMs ?? 18_000));
  const triedPages: string[] = [];

  let browser: Browser | null = null;
  const state: {
    captured: { url: URL; postData: string | null; contentType: string; headers: Record<string, string> } | null;
    capturedResponse: { headers: Record<string, string>; bodyText: string } | null;
    authSeen: string[];
    blockedHosts: Set<string>;
  } = { captured: null, capturedResponse: null, authSeen: [], blockedHosts: new Set() };

  // Hard cap: the dashboard proxy gives up on slow requests, so abort the browser well before that.
  const hardCap = setTimeout(() => void browser?.close().catch(() => undefined), Math.max(10_000, deadline - Date.now() + 3_000));
  try {
    browser = await chromium.launch({ headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] });
    const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    context.setDefaultTimeout(6_000);
    context.setDefaultNavigationTimeout(8_000);

    await context.route('**/*', async (route: Route) => {
      const req = route.request();
      let parsed: URL;
      try {
        parsed = new URL(req.url());
      } catch {
        await route.abort('blockedbyclient');
        return;
      }
      const method = req.method().toUpperCase();
      const idp = parsed.protocol === 'https:' && isIdentityProviderHost(parsed.hostname);
      if (!idp) {
        const destCheck = await isDestinationAllowed(req.url(), input.approvedScope, allowPrivate);
        if (!destCheck.allowed) {
          await route.abort('blockedbyclient');
          return;
        }
      }

      if (method === 'POST') {
        // Part of the login journey of the operator's own test account (e.g. an
        // "is this email registered" lookup, then the password submit). Payment /
        // order / state-changing paths stay refused by the safety guard.
        try {
          assertSafeProductionRequest(parsed.pathname + parsed.search, 'POST', { purpose: 'test_account_login' });
        } catch {
          await route.abort('blockedbyclient');
          return;
        }
        const postData = req.postData();
        if (!state.captured && carriesPassword(postData, input.password)) {
          const headers: Record<string, string> = {};
          const all = req.headers();
          for (const name of CAPTURED_REQUEST_HEADERS) if (all[name]) headers[name] = all[name];
          state.captured = { url: parsed, postData, contentType: String(all['content-type'] ?? ''), headers };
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
      if (response.request().method() === 'POST' && (response.status() === 403 || response.status() === 429)) {
        const host = new URL(response.url()).hostname;
        if (isIdentityProviderHost(host) || input.approvedScope.some((h) => host === h || host.endsWith(`.${h}`))) state.blockedHosts.add(host);
      }
      if (!state.captured || state.capturedResponse) return;
      if (response.request().method() !== 'POST' || response.url() !== state.captured.url.toString()) return;
      let bodyText = '';
      try {
        bodyText = await response.text();
      } catch {
        /* ignore */
      }
      state.capturedResponse = { headers: response.headers(), bodyText };
    });
    page.on('request', async (request) => {
      if (!state.captured || !state.capturedResponse) return;
      const auth = (await request.allHeaders().catch(() => ({}) as Record<string, string>))['authorization'];
      if (auth) state.authSeen.push(auth.replace(/^Bearer\s+/i, '').trim());
    });

    // Playwright's response.headers() strips Set-Cookie entirely, so the only
    // reliable way to detect a cookie-based session is to diff the browser's
    // actual cookie jar before and after the login attempt.
    const cookieNamesBefore = new Set((await context.cookies()).map((c) => c.name));

    // Links the site itself offers for signing in come first, then common paths.
    const candidatePaths: string[] = [];
    if (input.loginPageHint) candidatePaths.push(input.loginPageHint);
    try {
      await page.goto(base.toString(), { waitUntil: 'domcontentloaded' });
      const hrefs = await page.$$eval('a[href]', (els) => els.map((e) => (e as unknown as { href: string }).href));
      for (const href of hrefs) {
        try {
          const u = new URL(href);
          if (u.origin === base.origin && /log-?in|sign-?in/i.test(u.pathname) && !candidatePaths.includes(u.pathname)) candidatePaths.push(u.pathname);
        } catch {
          /* ignore malformed href */
        }
        if (candidatePaths.length >= 3) break;
      }
    } catch {
      /* homepage unreachable; fall back to common paths */
    }
    for (const p of LOGIN_PATH_CANDIDATES) if (!candidatePaths.includes(p)) candidatePaths.push(p);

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
      if (/404|not found/i.test(await page.title().catch(() => ''))) continue;

      const emailInput = page.locator(EMAIL_INPUT).first();
      const passInput = page.locator(PASSWORD_INPUT).first();
      // SPA login forms render after domcontentloaded.
      await emailInput.waitFor({ state: 'visible', timeout: 3_000 }).catch(() => undefined);
      if ((await emailInput.count().catch(() => 0)) === 0) continue;

      try {
        await emailInput.fill(input.email);
        if ((await passInput.count().catch(() => 0)) === 0) {
          // "Email first, then continue, then password" flow.
          await emailInput.press('Enter');
          await passInput.waitFor({ state: 'visible', timeout: 4_000 }).catch(() => undefined);
          if ((await passInput.count().catch(() => 0)) === 0) {
            const next = page.getByRole('button', { name: CONTINUE_BUTTON }).first();
            if ((await next.count().catch(() => 0)) > 0) {
              await next.click().catch(() => undefined);
              await passInput.waitFor({ state: 'visible', timeout: 4_000 }).catch(() => undefined);
            }
          }
          if ((await passInput.count().catch(() => 0)) === 0) continue;
        }
        await passInput.fill(input.password);
        await Promise.all([
          page.waitForResponse((r) => state.captured !== null && r.url() === state.captured.url.toString() && r.request().method() === 'POST', { timeout: 6_000 }).catch(() => null),
          passInput.press('Enter'),
        ]);
        // waitForResponse resolves as soon as the event fires, which races our
        // own `page.on('response')` listener's async body (reading the response
        // text) — give that listener a bounded moment to actually finish.
        const grace = Date.now() + 1_500;
        while (state.captured && !state.capturedResponse && Date.now() < grace) {
          await new Promise((resolve) => setTimeout(resolve, 50));
        }
        // Watch which token the site's own page then attaches to its API calls.
        const watchUntil = Math.min(Date.now() + 5_000, deadline + 2_000);
        while (state.capturedResponse && state.authSeen.length === 0 && Date.now() < watchUntil) {
          await new Promise((resolve) => setTimeout(resolve, 100));
        }
      } catch {
        /* this page didn't work out; try the next candidate */
      }

      if (state.captured) break;
    }

    if (!state.captured) {
      const blocked = [...state.blockedHosts];
      return {
        success: false,
        error: blocked.length
          ? `The login service (${blocked.join(', ')}) rejected the automated browser (HTTP 403/429 — bot protection / WAF). The tool does not bypass that; ask the site owner to allow-list the test traffic, or paste a token manually.`
          : 'Could not find and submit a login form on any common login path.',
        triedPages,
      };
    }

    const captured = state.captured;
    let loginEmailField: string | undefined;
    let loginPasswordField: string | undefined;
    let loginBodyTemplate: string | undefined;
    if (captured.postData) {
      const t = templatizeBody(captured.postData, captured.contentType, input.email, input.password);
      loginEmailField = t.emailField;
      loginPasswordField = t.passwordField;
      loginBodyTemplate = t.template;
    }

    let loginTokenJsonPath: string | undefined;
    let loginTokenHeaderName: string | undefined;
    let loginTokenUse: 'bearer' | undefined;
    let cookieBased = false;
    if (state.capturedResponse) {
      const resp = state.capturedResponse;
      for (const h of ['x-auth-token', 'x-access-token', 'x-session-token']) {
        if (resp.headers[h]) {
          loginTokenHeaderName = h;
          break;
        }
      }
      if (!loginTokenHeaderName && resp.bodyText) {
        try {
          const parsedBody = JSON.parse(resp.bodyText) as unknown;
          const matched = collectTokenLeaves(parsedBody).find((leaf) => state.authSeen.includes(leaf.value));
          if (matched) {
            loginTokenJsonPath = matched.path;
            loginTokenUse = 'bearer';
          } else {
            loginTokenJsonPath = findTokenJsonPath(parsedBody);
          }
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
      loginPath: captured.url.origin === base.origin ? captured.url.pathname : captured.url.toString(),
      loginEmailField,
      loginPasswordField,
      loginTokenJsonPath,
      loginTokenHeaderName,
      loginHeaders: Object.keys(captured.headers).length ? captured.headers : undefined,
      loginBodyTemplate,
      loginTokenUse,
      cookieBased,
      triedPages,
    };
  } catch (err) {
    return { success: false, error: err instanceof Error ? err.message.slice(0, 240) : 'Login discovery failed.', triedPages };
  } finally {
    clearTimeout(hardCap);
    await browser?.close().catch(() => undefined);
  }
}
