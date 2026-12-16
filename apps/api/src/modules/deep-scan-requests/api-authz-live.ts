import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';

type ApiProbe = { status: number; bytes: number; durationMs: number };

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
    headers: {
      accept: 'application/json',
      ...(bearerToken ? { authorization: `Bearer ${bearerToken}` } : {}),
    },
  });
  return { status: response.status, bytes: response.body.length, durationMs: response.durationMs };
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
  const policy: NetworkPolicy = { allowedHostPatterns: input.approvedScope, allowPrivateNetworks: false };
  const unauthUrl = sameOriginPath(base, input.unauthenticatedPath);
  const ownerUrl = sameOriginPath(base, input.ownerResourcePath);
  const crossTenantUrl = sameOriginPath(base, input.crossTenantResourcePath);

  const unauth = await get(unauthUrl, policy);
  const owner = await get(ownerUrl, policy, input.ownerBearerToken);
  const crossTenant = await get(crossTenantUrl, policy, input.otherTenantBearerToken);

  const findings = [];
  if (unauth.status >= 200 && unauth.status < 300) {
    findings.push({
      code: 'API_UNAUTHENTICATED_ACCESS',
      title: 'Protected API resource accepted an unauthenticated request',
      severity: 'HIGH',
      confidence: 'HIGH',
      description: 'The supplied protected GET route returned a success status without an Authorization header.',
      recommendation: 'Enforce authentication middleware on the route and verify authorization on every request.',
      evidence: { path: redactedPath(input.unauthenticatedPath), status: unauth.status, responseBytes: unauth.bytes },
    });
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
    findings.push({
      code: 'API_CROSS_TENANT_OBJECT_ACCESS',
      title: 'Cross-tenant API resource access was permitted',
      severity: 'CRITICAL',
      confidence: 'HIGH',
      description: 'The supplied second-tenant test identity received a success status when requesting the first tenant\'s explicitly supplied synthetic resource path.',
      recommendation: 'Enforce object-level authorization on the server using the authenticated principal and resource tenant/owner relationship. Do not rely on opaque IDs.',
      evidence: { path: redactedPath(input.crossTenantResourcePath), status: crossTenant.status, responseBytes: crossTenant.bytes },
    });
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
