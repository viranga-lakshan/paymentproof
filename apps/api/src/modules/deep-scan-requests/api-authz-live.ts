import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { isLabHostAllowed } from '../../lib/network';

type ApiProbe = { status: number; bytes: number; durationMs: number; contentType: string; isJson: boolean; isHtml: boolean };

function redactedPath(path: string): string {
  const url = new URL(path, 'https://approved.invalid');
  for (const key of url.searchParams.keys()) url.searchParams.set(key, '[REDACTED]');
  return url.pathname + url.search;
}

function sameOriginPath(base: URL, path: string): URL {
  const url = new URL(path, base);
  if (url.origin !== base.origin || url.username || url.password || url.hash) {
    throw new Error('API test paths must remain on the approved website origin');
  }
  return url;
}

async function get(url: URL, policy: NetworkPolicy, bearerToken?: string): Promise<ApiProbe> {
  const response = await safeFetch(url.toString(), policy, {
    method: 'GET',
    timeoutMs: 6_000,
    maxBytes: 64 * 1024,
    maxRedirects: 0,
    followRedirects: false,
    headers: {
      accept: 'application/json',
      ...(bearerToken ? { authorization: `Bearer ${bearerToken}` } : {}),
    },
  });
  const contentType = String(response.headers['content-type'] ?? '').toLowerCase();
  const sample = response.body.subarray(0, 256).toString('utf8').trimStart();
  const isHtml = contentType.includes('text/html') || sample.startsWith('<!') || sample.toLowerCase().startsWith('<html');
  const isJson = contentType.includes('application/json') || contentType.includes('+json') || sample.startsWith('{') || sample.startsWith('[');
  return { status: response.status, bytes: response.body.length, durationMs: response.durationMs, contentType, isJson, isHtml };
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
  ownerBearerToken: string;
  otherTenantBearerToken: string;
}) {
  const base = new URL(input.baseUrl);
  const policy: NetworkPolicy = { allowedHostPatterns: input.approvedScope, allowPrivateNetworks: isLabHostAllowed(base.hostname) };
  const unauthUrl = sameOriginPath(base, input.unauthenticatedPath);
  const ownerUrl = sameOriginPath(base, input.ownerResourcePath);
  const crossTenantUrl = sameOriginPath(base, input.crossTenantResourcePath);

  const unauth = await get(unauthUrl, policy);
  const owner = await get(ownerUrl, policy, input.ownerBearerToken);
  const crossTenant = await get(crossTenantUrl, policy, input.otherTenantBearerToken);

  const findings = [];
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
  if (crossTenant.status >= 200 && crossTenant.status < 300) {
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
    } else {
      findings.push({
        code: 'API_CROSS_TENANT_OBJECT_ACCESS',
        title: 'Cross-tenant API resource access was permitted',
        severity: 'CRITICAL',
        confidence: crossTenant.isJson ? 'HIGH' : 'MEDIUM',
        description: 'The supplied second-tenant test identity received a success status when requesting the first tenant\'s explicitly supplied synthetic resource path.',
        recommendation: 'Enforce object-level authorization on the server using the authenticated principal and resource tenant/owner relationship. Do not rely on opaque IDs.',
        evidence: { path: redactedPath(input.crossTenantResourcePath), status: crossTenant.status, responseBytes: crossTenant.bytes, isJson: crossTenant.isJson },
      });
    }
  }

  return {
    module: 'api_authz_read_only',
    summary: 'Read-only unauthenticated, owner-access and cross-tenant authorization checks completed.',
    scopeNote: 'Only three GET requests were sent to same-origin paths under the approved host scope. Response bodies and credentials were not stored. Use synthetic staging records and least-privilege test identities only.',
    testedParameters: 3,
    requestsSent: 3,
    tested: [
      { check: 'unauthenticated', path: redactedPath(input.unauthenticatedPath), status: unauth.status },
      { check: 'owner_access', path: redactedPath(input.ownerResourcePath), status: owner.status },
      { check: 'cross_tenant_access', path: redactedPath(input.crossTenantResourcePath), status: crossTenant.status },
    ],
    findings,
  };
}
