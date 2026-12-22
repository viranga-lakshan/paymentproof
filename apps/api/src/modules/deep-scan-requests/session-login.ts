import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { isLabHostAllowed } from '../../lib/network';
import { discoverLoginFlow, isIdentityProviderHost, type LoginDiscoveryResult } from './login-flow-discovery';
import { assertSafeProductionRequest } from './production-safety-guard';
import type { ApiAuthzStoredConfig } from './website-config';

export interface SessionLoginResult {
  success: boolean;
  /** Bearer/JWT-style token extracted from the response, if any. */
  token?: string;
  /** Set-Cookie value(s) to replay as the "Cookie" header, if cookie-based. */
  cookie?: string;
  status?: number;
  error?: string;
}

function getByPath(obj: unknown, path: string): unknown {
  if (!path) return undefined;
  let cur: unknown = obj;
  for (const rawPart of path.split('.')) {
    const part = rawPart.trim();
    if (!part || cur === null || typeof cur !== 'object') return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

const DEFAULT_TOKEN_KEYS = ['token', 'accessToken', 'access_token', 'jwt', 'sessionToken', 'authToken'];

function findDefaultToken(parsed: Record<string, unknown>): string | undefined {
  for (const key of DEFAULT_TOKEN_KEYS) {
    if (typeof parsed[key] === 'string') return parsed[key] as string;
  }
  const nested = parsed.data ?? parsed.result ?? parsed.session;
  if (nested && typeof nested === 'object') {
    for (const key of DEFAULT_TOKEN_KEYS) {
      const v = (nested as Record<string, unknown>)[key];
      if (typeof v === 'string') return v;
    }
  }
  return undefined;
}

/**
 * Generic "log in as the operator's own approved test account" flow. It works
 * against any website because the operator describes that site's own login
 * API once (path, request field names, where the token comes back) instead of
 * this code assuming a particular shape. The only side effect is creating a
 * new session for a test account the operator controls and explicitly
 * approved — the same action a human tester would perform by hand.
 */
export async function performSessionLogin(input: {
  baseUrl: string;
  approvedScope: string[];
  email: string;
  password: string;
  authConfig: ApiAuthzStoredConfig;
}): Promise<SessionLoginResult> {
  const { authConfig } = input;
  const loginPath = authConfig.loginPath?.trim();
  if (!loginPath) return { success: false, error: 'No login path configured for automatic sign-in.' };

  let base: URL;
  let url: URL;
  try {
    base = new URL(input.baseUrl);
    url = new URL(loginPath, base);
  } catch {
    return { success: false, error: 'Login path is not a valid URL or relative path.' };
  }
  if (url.username || url.password || url.hash) {
    return { success: false, error: 'Login URL must not contain embedded credentials or a fragment.' };
  }
  const idpHost = url.protocol === 'https:' && isIdentityProviderHost(url.hostname);
  const inScope =
    idpHost ||
    url.origin === base.origin ||
    input.approvedScope.some((h) => url.hostname === h || url.hostname.endsWith(`.${h}`));
  if (!inScope) {
    return { success: false, error: `Login host "${url.hostname}" is outside the approved testing scope.` };
  }

  try {
    assertSafeProductionRequest(url.pathname + url.search, 'POST', { purpose: 'test_account_login' });
  } catch (err) {
    return { success: false, error: err instanceof Error ? err.message : 'Login request blocked by the production safety guard.' };
  }

  const emailField = authConfig.loginEmailField?.trim() || 'email';
  const passwordField = authConfig.loginPasswordField?.trim() || 'password';
  const template = authConfig.loginBodyTemplate;
  const templateIsJson = !template || /json/i.test(authConfig.loginHeaders?.['content-type'] ?? 'json');
  const fill = (value: string) => (templateIsJson ? JSON.stringify(value).slice(1, -1) : encodeURIComponent(value));
  const body = template
    ? template.split('{{email}}').join(fill(input.email)).split('{{password}}').join(fill(input.password))
    : JSON.stringify({
        [emailField]: input.email,
        [passwordField]: input.password,
        ...(authConfig.loginExtraFields ?? {}),
      });

  const policy: NetworkPolicy = {
    allowedHostPatterns: idpHost ? [...input.approvedScope, url.hostname] : input.approvedScope,
    allowPrivateNetworks: isLabHostAllowed(base.hostname),
  };
  let response: Awaited<ReturnType<typeof safeFetch>>;
  try {
    response = await safeFetch(url.toString(), policy, {
      method: 'POST',
      timeoutMs: 8_000,
      maxBytes: 64 * 1024,
      maxRedirects: 0,
      followRedirects: false,
      headers: { accept: 'application/json', 'content-type': 'application/json', ...(template ? authConfig.loginHeaders ?? {} : {}) },
      body,
    });
  } catch (err) {
    return { success: false, error: err instanceof Error ? err.message.slice(0, 240) : 'Login request failed.' };
  }

  if (response.status < 200 || response.status >= 300) {
    return { success: false, status: response.status, error: `Login endpoint returned HTTP ${response.status}.` };
  }

  const rawBody = response.body.toString('utf8');
  let parsed: unknown = null;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    /* non-JSON response; a token may still arrive via header or Set-Cookie */
  }

  let token: string | undefined;
  if (authConfig.loginTokenHeaderName) {
    const headerVal = response.headers[authConfig.loginTokenHeaderName.toLowerCase()];
    if (typeof headerVal === 'string') token = headerVal.replace(/^Bearer\s+/i, '').trim();
  }
  if (!token && authConfig.loginTokenJsonPath && parsed !== null) {
    const found = getByPath(parsed, authConfig.loginTokenJsonPath);
    if (typeof found === 'string' && found.length > 0) token = found;
  }
  if (!token && !authConfig.loginTokenJsonPath && !authConfig.loginTokenHeaderName && parsed && typeof parsed === 'object') {
    token = findDefaultToken(parsed as Record<string, unknown>);
  }

  const setCookie = response.headers['set-cookie'];
  const cookie = Array.isArray(setCookie) ? setCookie.join('; ') : typeof setCookie === 'string' ? setCookie : undefined;

  if (!token && !cookie) {
    return {
      success: false,
      status: response.status,
      error: 'Login succeeded (2xx) but no token or cookie could be located in the response. Configure the token JSON path or header name for this site.',
    };
  }

  return { success: true, token, cookie, status: response.status };
}

export interface SessionLoginRefreshResult {
  config: ApiAuthzStoredConfig;
  changed: boolean;
  accountA?: SessionLoginResult;
  accountB?: SessionLoginResult;
}

/**
 * Re-logs-in as each configured test account and swaps in the fresh
 * token/cookie, for any site whose login shape has been described once in
 * `authConfig`. Returns the (possibly unchanged) config plus per-account
 * diagnostics; the caller decides whether/how to persist it.
 */
export async function refreshSessionLoginCredentials(input: {
  baseUrl: string;
  approvedScope: string[];
  authConfig: ApiAuthzStoredConfig;
}): Promise<SessionLoginRefreshResult> {
  const cfg = input.authConfig;
  if (cfg.authType !== 'SESSION_LOGIN' || !cfg.loginPath?.trim()) {
    return { config: cfg, changed: false };
  }

  let next = cfg;
  let changed = false;
  let accountA: SessionLoginResult | undefined;
  let accountB: SessionLoginResult | undefined;

  if (cfg.accountAEmail && cfg.accountAPassword) {
    accountA = await performSessionLogin({
      baseUrl: input.baseUrl,
      approvedScope: input.approvedScope,
      email: cfg.accountAEmail,
      password: cfg.accountAPassword,
      authConfig: cfg,
    });
    const value = accountA.token ?? accountA.cookie;
    if (accountA.success && value) {
      next = { ...next, ownerBearerToken: value };
      changed = true;
    }
  }

  if (cfg.accountBEmail && cfg.accountBPassword) {
    accountB = await performSessionLogin({
      baseUrl: input.baseUrl,
      approvedScope: input.approvedScope,
      email: cfg.accountBEmail,
      password: cfg.accountBPassword,
      authConfig: cfg,
    });
    const value = accountB.token ?? accountB.cookie;
    if (accountB.success && value) {
      next = { ...next, otherTenantBearerToken: value };
      changed = true;
    }
  }

  return { config: next, changed, accountA, accountB };
}

/**
 * SESSION_LOGIN sites need their login API shape only once. When the operator
 * supplied just the test account email/password, log in through the real login
 * page in a browser and learn the shape automatically, merging it into the
 * returned config (the caller persists it).
 */
export async function ensureLoginShape(input: {
  baseUrl: string;
  approvedScope: string[];
  authConfig: ApiAuthzStoredConfig;
  allowPrivateNetworks?: boolean;
}): Promise<{ config: ApiAuthzStoredConfig; changed: boolean; discovery?: LoginDiscoveryResult }> {
  const cfg = input.authConfig;
  if (cfg.authType !== 'SESSION_LOGIN' || cfg.loginPath?.trim() || !cfg.accountAEmail || !cfg.accountAPassword) {
    return { config: cfg, changed: false };
  }
  const discovery = await discoverLoginFlow({
    baseUrl: input.baseUrl,
    approvedScope: input.approvedScope,
    email: cfg.accountAEmail,
    password: cfg.accountAPassword,
    allowPrivateNetworks: input.allowPrivateNetworks,
  });
  if (!discovery.success) return { config: cfg, changed: false, discovery };
  return { config: applyLoginDiscovery(cfg, discovery), changed: true, discovery };
}

export function applyLoginDiscovery(cfg: ApiAuthzStoredConfig, d: LoginDiscoveryResult): ApiAuthzStoredConfig {
  return {
    ...cfg,
    loginPath: d.loginPath ?? cfg.loginPath,
    loginEmailField: d.loginEmailField ?? cfg.loginEmailField,
    loginPasswordField: d.loginPasswordField ?? cfg.loginPasswordField,
    loginTokenJsonPath: d.loginTokenJsonPath ?? cfg.loginTokenJsonPath,
    loginTokenHeaderName: d.loginTokenHeaderName ?? cfg.loginTokenHeaderName,
    loginHeaders: d.loginHeaders ?? cfg.loginHeaders,
    loginBodyTemplate: d.loginBodyTemplate ?? cfg.loginBodyTemplate,
    loginTokenUse: d.loginTokenUse ?? cfg.loginTokenUse,
  };
}
