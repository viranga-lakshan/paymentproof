import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { createHash } from 'node:crypto';
import { isLabHostAllowed } from '../../lib/network';
import { assertSafeProductionRequest, buildAuthHeadersForIdentity } from './production-safety-guard';
import type { ApiAuthzStoredConfig } from './website-config';

type ApiProbe = {
  status: number;
  bytes: number;
  durationMs: number;
  contentType: string;
  isJson: boolean;
  isHtml: boolean;
  isEmptyJson: boolean;
  bodySha256: string;
};

export type JwtClaimSummary = {
  isJwt: boolean;
  sub: string | null;
  email: string | null;
  customerId: string | null;
  tokenUse: string | null;
  iss: string | null;
  exp: number | null;
  expired: boolean;
};

export function inspectJwtClaims(rawToken: string | undefined): JwtClaimSummary {
  const empty: JwtClaimSummary = {
    isJwt: false,
    sub: null,
    email: null,
    customerId: null,
    tokenUse: null,
    iss: null,
    exp: null,
    expired: false,
  };
  if (!rawToken) return empty;
  const token = rawToken.replace(/^Bearer\s+/i, '').trim();
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[1]) return empty;
  try {
    const padded = parts[1].replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(parts[1].length / 4) * 4, '=');
    const payload = JSON.parse(Buffer.from(padded, 'base64').toString('utf8')) as Record<string, unknown>;
    const exp = typeof payload.exp === 'number' ? payload.exp : null;
    const nowSec = Math.floor(Date.now() / 1000);
    return {
      isJwt: true,
      sub: typeof payload.sub === 'string' ? payload.sub : null,
      email: typeof payload.email === 'string' ? payload.email : null,
      customerId: typeof payload['custom:customer_id'] === 'string'
        ? payload['custom:customer_id']
        : typeof payload.customerId === 'string' || typeof payload.customerId === 'number'
          ? String(payload.customerId)
          : null,
      tokenUse: typeof payload.token_use === 'string' ? payload.token_use : null,
      iss: typeof payload.iss === 'string' ? payload.iss : null,
      exp,
      expired: exp !== null ? exp <= nowSec : false,
    };
  } catch {
    return empty;
  }
}

function isEmptyJsonPayload(rawBody: string): boolean {
  try {
    const parsed = JSON.parse(rawBody) as unknown;
    if (parsed === null) return true;
    if (Array.isArray(parsed)) return parsed.length === 0;
    if (typeof parsed === 'object') {
      const vals = Object.values(parsed as Record<string, unknown>);
      if (vals.length === 0) return true;
      return vals.every((v) =>
        v === null ||
        v === '' ||
        v === 0 ||
        (Array.isArray(v) && v.length === 0) ||
        (typeof v === 'object' && v !== null && !Array.isArray(v) && Object.keys(v).length === 0),
      );
    }
    return false;
  } catch {
    return false;
  }
}

export function redactedPath(path: string): string {
  const url = new URL(path, 'https://approved.invalid');
  for (const key of url.searchParams.keys()) url.searchParams.set(key, '[REDACTED]');
  return url.pathname + url.search;
}

function isHostInScope(hostname: string, approvedScope: string[]): boolean {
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

export function resolveApprovedApiUrl(base: URL, pathOrUrl: string, approvedScope: string[]): URL {
  const url = new URL(pathOrUrl, base);
  if (url.username || url.password || url.hash) {
    throw new Error('API test URLs must not contain credentials or fragments');
  }
  if (url.origin !== base.origin && !isHostInScope(url.hostname, approvedScope)) {
    throw new Error(`API test host "${url.hostname}" is outside the approved testing scope`);
  }
  return url;
}

async function get(url: URL, policy: NetworkPolicy, authHeaders: Record<string, string> = {}): Promise<ApiProbe> {
  assertSafeProductionRequest(url.pathname + url.search, 'GET', { purpose: 'authenticated_read_only_resource' });
  const response = await safeFetch(url.toString(), policy, {
    method: 'GET',
    timeoutMs: 6_000,
    maxBytes: 64 * 1024,
    maxRedirects: 0,
    followRedirects: false,
    headers: {
      accept: 'application/json',
      ...authHeaders,
    },
  });
  const contentType = String(response.headers['content-type'] ?? '').toLowerCase();
  const bodyStr = response.body.toString('utf8');
  const sample = bodyStr.slice(0, 256).trimStart();
  const isHtml = contentType.includes('text/html') || sample.startsWith('<!') || sample.toLowerCase().startsWith('<html');
  const isJson = contentType.includes('application/json') || contentType.includes('+json') || sample.startsWith('{') || sample.startsWith('[');
  const isEmptyJson = isJson ? isEmptyJsonPayload(bodyStr) : false;
  const bodySha256 = createHash('sha256').update(response.body).digest('hex');
  return { status: response.status, bytes: response.body.length, durationMs: response.durationMs, contentType, isJson, isHtml, isEmptyJson, bodySha256 };
}

/**
 * Read-only API authorization verification. Credentials are accepted for this
 * request only, never persisted, never returned, and never included in audit data.
 */
export async function runReadOnlyApiAuthorizationChecks(input: {
  baseUrl: string;
  approvedScope: string[];
  unauthenticatedPath: string;
  ownerResourcePath: string;
  crossTenantResourcePath: string;
  ownerBearerToken?: string;
  otherTenantBearerToken?: string;
  authConfig?: ApiAuthzStoredConfig;
}) {
  const base = new URL(input.baseUrl);
  const policy: NetworkPolicy = { allowedHostPatterns: input.approvedScope, allowPrivateNetworks: isLabHostAllowed(base.hostname) };
  const unauthUrl = resolveApprovedApiUrl(base, input.unauthenticatedPath, input.approvedScope);
  const ownerUrl = resolveApprovedApiUrl(base, input.ownerResourcePath, input.approvedScope);
  const crossTenantUrl = resolveApprovedApiUrl(base, input.crossTenantResourcePath, input.approvedScope);

  const headersA = input.authConfig
    ? buildAuthHeadersForIdentity(input.authConfig, 'A')
    : (input.ownerBearerToken ? { authorization: `Bearer ${input.ownerBearerToken}` } : {});
  const headersB = input.authConfig
    ? buildAuthHeadersForIdentity(input.authConfig, 'B')
    : (input.otherTenantBearerToken ? { authorization: `Bearer ${input.otherTenantBearerToken}` } : {});
  const hasB = Object.keys(headersB).length > 0;

  const tokenA = input.authConfig?.ownerBearerToken ?? input.ownerBearerToken;
  const tokenB = input.authConfig?.otherTenantBearerToken ?? input.otherTenantBearerToken;
  const claimsA = inspectJwtClaims(tokenA);
  const claimsB = inspectJwtClaims(tokenB);
  const sameRawToken = Boolean(tokenA && tokenB && tokenA.replace(/^Bearer\s+/i, '').trim() === tokenB.replace(/^Bearer\s+/i, '').trim());
  const sameJwtSub = Boolean(claimsA.sub && claimsB.sub && claimsA.sub === claimsB.sub);
  const distinctIdentities = Boolean(hasB && !sameRawToken && !sameJwtSub && !claimsA.expired && !claimsB.expired);

  const unauth = await get(unauthUrl, policy);
  const owner = await get(ownerUrl, policy, headersA);
  const crossUnauth = crossTenantUrl.toString() === unauthUrl.toString() ? unauth : await get(crossTenantUrl, policy);
  const crossTenant = hasB ? await get(crossTenantUrl, policy, headersB) : null;

  const findings = [];
  if (claimsA.expired || claimsB.expired) {
    findings.push({
      code: 'API_TEST_TOKEN_EXPIRED',
      title: 'Supplied API test token is expired',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      description: `One or more supplied JWT test tokens have an expired "exp" claim (Account A expired=${claimsA.expired}, Account B expired=${claimsB.expired}). Refresh the test tokens before relying on authorization results.`,
      recommendation: 'Supply fresh, unexpired test account tokens and re-run verification.',
      evidence: { accountAExpired: claimsA.expired, accountBExpired: claimsB.expired },
    });
  }
  if (hasB && (sameRawToken || sameJwtSub)) {
    findings.push({
      code: 'API_IDENTITIES_NOT_DISTINCT',
      title: 'Account A and Account B resolve to the same identity',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      description: 'Account A and Account B supplied the same token or JWT subject ("sub"). Cross-tenant IDOR cannot be verified without two distinct test accounts.',
      recommendation: 'Configure two separate test accounts (Account A and Account B) with distinct identities and re-test.',
      evidence: { sameRawToken, sameJwtSub },
    });
  }
  if (unauth.status >= 200 && unauth.status < 300) {
    if (unauth.isHtml && !unauth.isJson) {
      findings.push({
        code: 'API_ENDPOINT_RETURNED_HTML',
        title: 'Supplied API path returned an HTML page instead of JSON',
        severity: 'INFORMATIONAL',
        confidence: 'LOW',
        description: 'The supplied unauthenticated GET route returned a 2xx HTML response rather than JSON API data. This is often a storefront or SPA fallback route rather than a protected API resource.',
        recommendation: 'Verify the exact JSON API endpoint path on the target application before concluding unauthenticated API access.',
        evidence: { path: redactedPath(input.unauthenticatedPath), status: unauth.status, contentType: unauth.contentType || 'unknown' },
      });
    } else {
      findings.push({
        code: 'API_UNAUTHENTICATED_ACCESS',
        title: 'Protected API resource accepted an unauthenticated request',
        severity: 'HIGH',
        confidence: unauth.isJson ? 'HIGH' : 'MEDIUM',
        description: 'The supplied protected GET route returned a success status without an Authorization header.',
        recommendation: 'Enforce authentication middleware on the route and verify authorization on every request.',
        evidence: { path: redactedPath(input.unauthenticatedPath), status: unauth.status, responseBytes: unauth.bytes, isJson: unauth.isJson },
      });
    }
  }
  if (owner.status < 200 || owner.status >= 300) {
    findings.push({
      code: 'API_OWNER_ACCESS_UNEXPECTED',
      title: 'Owner test identity could not access its own test resource',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      description: 'The supplied owner test identity did not receive a successful response for its own resource. The test account, token, or path may be misconfigured.',
      recommendation: 'Verify the owner test identity and resource path before interpreting the cross-tenant result.',
      evidence: { path: redactedPath(input.ownerResourcePath), status: owner.status },
    });
  }
  if (crossTenant && crossTenant.status >= 200 && crossTenant.status < 300) {
    if (crossTenant.isHtml && !crossTenant.isJson) {
      findings.push({
        code: 'API_CROSS_TENANT_RETURNED_HTML',
        title: 'Cross-tenant API path returned HTML instead of JSON',
        severity: 'INFORMATIONAL',
        confidence: 'LOW',
        description: 'The supplied cross-tenant GET path returned a 2xx HTML page rather than JSON API data, which does not confirm cross-tenant object access.',
        recommendation: 'Provide an exact JSON API resource endpoint belonging to Account A and re-test.',
        evidence: { path: redactedPath(input.crossTenantResourcePath), status: crossTenant.status, contentType: crossTenant.contentType || 'unknown' },
      });
    } else if (!distinctIdentities) {
      findings.push({
        code: 'API_CROSS_TENANT_UNVERIFIED_IDENTITY',
        title: 'Cross-tenant check returned 2xx but Account A and B identities were not independently verified as distinct and unexpired',
        severity: 'MEDIUM',
        confidence: 'LOW',
        description: 'The cross-tenant GET returned 2xx, but the supplied tokens were either identical, shared the same JWT subject, or were expired.',
        recommendation: 'Provide two distinct, unexpired test account tokens and re-test.',
        evidence: { path: redactedPath(input.crossTenantResourcePath), status: crossTenant.status, responseBytes: crossTenant.bytes, sameRawToken, sameJwtSub },
      });
    } else if (crossTenant.isEmptyJson || (crossUnauth.status >= 200 && crossUnauth.status < 300 && crossUnauth.bodySha256 === crossTenant.bodySha256)) {
      findings.push({
        code: 'API_CROSS_TENANT_EMPTY_OR_GENERIC_RESPONSE',
        title: 'Cross-tenant endpoint returned an empty or generic JSON response (IDOR not proven)',
        severity: 'INFORMATIONAL',
        confidence: 'LOW',
        description: `Account B received HTTP ${crossTenant.status} (${crossTenant.bytes} bytes), but the response was ${crossTenant.isEmptyJson ? 'an empty JSON structure (e.g. empty array/object)' : 'identical to an unauthenticated request'}. This does not prove unauthorized access to Account A's data.`,
        recommendation: 'Test with a resource ID owned by Account A that returns non-empty Account A records when requested by Account A.',
        evidence: { path: redactedPath(input.crossTenantResourcePath), status: crossTenant.status, responseBytes: crossTenant.bytes, isEmptyJson: crossTenant.isEmptyJson, unauthStatus: crossUnauth.status },
      });
    } else {
      findings.push({
        code: 'API_CROSS_TENANT_OBJECT_ACCESS',
        title: 'Cross-tenant API resource access was permitted',
        severity: 'CRITICAL',
        confidence: crossTenant.isJson && crossUnauth.status >= 400 ? 'HIGH' : 'MEDIUM',
        description: 'The verified second-tenant test identity received a non-empty JSON success response when requesting Account A\'s protected resource path (while unauthenticated access was rejected).',
        recommendation: 'Enforce object-level authorization on the server using the authenticated principal and resource tenant/owner relationship. Do not rely on opaque IDs.',
        evidence: { path: redactedPath(input.crossTenantResourcePath), status: crossTenant.status, responseBytes: crossTenant.bytes, isJson: crossTenant.isJson, unauthStatus: crossUnauth.status },
      });
    }
  }

  return {
    module: 'api_authz_read_only',
    summary: hasB
      ? 'Read-only unauthenticated, owner-access and cross-tenant authorization checks completed.'
      : 'Read-only unauthenticated and single-account owner-access checks completed (cross-tenant NOT_TESTED: Account B not configured).',
    scopeNote: `Only ${hasB ? 'three' : 'two'} GET requests were sent to approved-scope endpoints. Response bodies and credentials were not stored. Use synthetic staging records and least-privilege test identities only.`,
    testedParameters: hasB ? 3 : 2,
    requestsSent: (crossTenantUrl.toString() === unauthUrl.toString() ? 2 : 3) + (hasB ? 1 : 0),
    claimsA,
    claimsB,
    distinctIdentities,
    tested: [
      { check: 'unauthenticated', path: redactedPath(input.unauthenticatedPath), status: unauth.status },
      { check: 'owner_access', path: redactedPath(input.ownerResourcePath), status: owner.status },
      ...(crossTenant ? [{ check: 'cross_tenant_access', path: redactedPath(input.crossTenantResourcePath), status: crossTenant.status }] : []),
    ],
    findings,
  };
}

const SENSITIVE_ENDPOINT_RE =
  /\/(orders?|invoices?|payments?|billing|cards?|accounts?|customers?|users?|me|profile|addresses?|subscriptions?|transactions?|wallets?|refunds?|admin|exports?|reports?)\b/i;

export interface TokenCapabilityEntry {
  path: string;
  withTokenStatus: number;
  withTokenReachable: boolean;
  withoutTokenStatus: number;
  withoutTokenReachable: boolean;
  sensitive: boolean;
  bytes: number;
}

/**
 * Token/API capability enumeration — "what can a hacker actually do with this
 * token". Sweeps the discovered, in-scope, read-only endpoint set twice (with
 * and without the supplied token) and builds an evidence-backed reachability
 * map. Flags endpoints reachable WITHOUT any token (broken authentication) and
 * summarizes the breadth of sensitive data the token can read. Strictly
 * read-only: every request is a guard-gated GET; credentials are never stored.
 */
export async function enumerateTokenCapabilities(input: {
  baseUrl: string;
  approvedScope: string[];
  discoveredEndpoints: string[];
  authConfig: ApiAuthzStoredConfig;
  maxEndpoints?: number;
}) {
  const base = new URL(input.baseUrl);
  const policy: NetworkPolicy = { allowedHostPatterns: input.approvedScope, allowPrivateNetworks: isLabHostAllowed(base.hostname) };
  const headers = buildAuthHeadersForIdentity(input.authConfig, 'A');
  const maxEndpoints = Math.max(1, Math.min(25, input.maxEndpoints ?? 15));

  // Only guard-allowed, in-scope, unique endpoints — bounded.
  const candidates: URL[] = [];
  const seen = new Set<string>();
  for (const raw of input.discoveredEndpoints) {
    if (candidates.length >= maxEndpoints) break;
    let url: URL;
    try {
      url = resolveApprovedApiUrl(base, raw, input.approvedScope);
    } catch {
      continue;
    }
    const key = url.pathname;
    if (seen.has(key)) continue;
    try {
      assertSafeProductionRequest(url.pathname + url.search, 'GET', { purpose: 'authenticated_read_only_resource' });
    } catch {
      continue;
    }
    seen.add(key);
    candidates.push(url);
  }

  const capabilities: TokenCapabilityEntry[] = [];
  let requestsSent = 0;
  for (const url of candidates) {
    let withToken: ApiProbe | null = null;
    let withoutToken: ApiProbe | null = null;
    try {
      withToken = await get(url, policy, headers);
      requestsSent += 1;
    } catch {
      withToken = null;
    }
    try {
      withoutToken = await get(url, policy);
      requestsSent += 1;
    } catch {
      withoutToken = null;
    }
    const withTokenReachable = Boolean(withToken && withToken.status >= 200 && withToken.status < 300 && withToken.isJson && !withToken.isEmptyJson);
    const withoutTokenReachable = Boolean(withoutToken && withoutToken.status >= 200 && withoutToken.status < 300 && withoutToken.isJson && !withoutToken.isEmptyJson);
    capabilities.push({
      path: redactedPath(url.pathname + url.search),
      withTokenStatus: withToken?.status ?? 0,
      withTokenReachable,
      withoutTokenStatus: withoutToken?.status ?? 0,
      withoutTokenReachable,
      sensitive: SENSITIVE_ENDPOINT_RE.test(url.pathname),
      bytes: withToken?.bytes ?? 0,
    });
  }

  const reachableWithToken = capabilities.filter((c) => c.withTokenReachable);
  const sensitiveReachable = reachableWithToken.filter((c) => c.sensitive);
  // Endpoints reachable WITHOUT a token = broken authentication (anyone can read).
  const unauthenticatedReachable = capabilities.filter((c) => c.withoutTokenReachable && c.sensitive);

  const findings = [];
  for (const entry of unauthenticatedReachable) {
    findings.push({
      code: 'API_UNAUTHENTICATED_SENSITIVE_ENDPOINT',
      title: 'Sensitive API endpoint reachable without authentication',
      severity: 'HIGH',
      confidence: 'HIGH',
      classification: 'CONFIRMED',
      endpoint: entry.path,
      method: 'GET',
      description: `The sensitive endpoint ${entry.path} returned a non-empty JSON success response (HTTP ${entry.withoutTokenStatus}) with NO Authorization header. Any unauthenticated attacker can read this data.`,
      recommendation: 'Require authentication and per-object authorization on this endpoint; default-deny and allow-list only genuinely public routes.',
      evidence: { path: entry.path, unauthenticatedStatus: entry.withoutTokenStatus, responseBytes: entry.bytes },
    });
  }
  if (sensitiveReachable.length > 0) {
    findings.push({
      code: 'API_TOKEN_BROAD_SENSITIVE_READ',
      title: 'Supplied token can read a broad set of sensitive endpoints',
      severity: sensitiveReachable.length >= 5 ? 'MEDIUM' : 'LOW',
      confidence: 'HIGH',
      classification: 'INFORMATIONAL',
      endpoint: sensitiveReachable[0]!.path,
      method: 'GET',
      description: `With the supplied token, ${sensitiveReachable.length} sensitive endpoint(s) returned non-empty data: ${sensitiveReachable.slice(0, 8).map((c) => c.path).join(', ')}. This is the data an attacker gains if this token is stolen (e.g. via XSS, a leaked log, or a phished session).`,
      recommendation: 'Scope tokens to least privilege, shorten token lifetime, bind tokens to narrow audiences/scopes, and monitor for anomalous breadth of access.',
      evidence: { reachableSensitiveCount: sensitiveReachable.length, sampleEndpoints: sensitiveReachable.slice(0, 10).map((c) => c.path) },
    });
  }

  return {
    module: 'api_token_capability',
    summary: `Token capability enumeration: ${reachableWithToken.length}/${capabilities.length} endpoint(s) reachable with the token (${sensitiveReachable.length} sensitive), ${unauthenticatedReachable.length} sensitive endpoint(s) reachable with NO token.`,
    scopeNote: `Read-only GET sweep of ${capabilities.length} approved-scope endpoint(s), each probed with and without the token. Response bodies and credentials were not stored.`,
    requestsSent,
    capabilities,
    findings,
  };
}
