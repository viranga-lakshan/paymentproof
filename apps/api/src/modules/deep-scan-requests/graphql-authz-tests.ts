import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { isLabHostAllowed } from '../../lib/network';
import { assertSafeProductionRequest, buildAuthHeadersForIdentity } from './production-safety-guard';
import { inspectJwtClaims, redactedPath, resolveApprovedApiUrl } from './api-authz-live';
import type { ApiAuthzStoredConfig } from './website-config';

type GraphqlProbe = { status: number; bytes: number; bodyJson: unknown; isJson: boolean; hasData: boolean; hasErrors: boolean };

type GraphqlAuthzFinding = {
  code: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  classification: 'CONFIRMED' | 'POTENTIAL' | 'INFORMATIONAL';
  endpoint?: string;
  method?: string;
  description: string;
  recommendation: string;
  evidence: Record<string, unknown>;
};

function graphqlResponseHasData(bodyJson: unknown): boolean {
  if (!bodyJson || typeof bodyJson !== 'object') return false;
  const data = (bodyJson as { data?: unknown }).data;
  if (!data || typeof data !== 'object') return false;
  return Object.values(data as Record<string, unknown>).some((v) => {
    if (v === null || v === undefined) return false;
    if (typeof v === 'object' && !Array.isArray(v)) return Object.keys(v as object).length > 0;
    if (Array.isArray(v)) return v.length > 0;
    return true;
  });
}

function graphqlResponseHasErrors(bodyJson: unknown): boolean {
  if (!bodyJson || typeof bodyJson !== 'object') return false;
  const errors = (bodyJson as { errors?: unknown }).errors;
  return Array.isArray(errors) && errors.length > 0;
}

async function runGraphqlOperation(
  url: URL,
  policy: NetworkPolicy,
  headers: Record<string, string>,
  operation: string,
  purpose: 'graphql_authz_query_test' | 'authorized_graphql_mutating_authz_test',
): Promise<GraphqlProbe> {
  assertSafeProductionRequest(url.pathname + url.search, 'POST', { purpose });
  const response = await safeFetch(url.toString(), policy, {
    method: 'POST',
    timeoutMs: 8_000,
    maxBytes: 64 * 1024,
    maxRedirects: 0,
    followRedirects: false,
    headers: { accept: 'application/json', 'content-type': 'application/json', ...headers },
    body: JSON.stringify({ query: operation }),
  });
  const bodyText = response.body.toString('utf8');
  let bodyJson: unknown = null;
  let isJson = false;
  try {
    bodyJson = JSON.parse(bodyText);
    isJson = true;
  } catch {
    isJson = false;
  }
  return {
    status: response.status,
    bytes: response.body.length,
    bodyJson,
    isJson,
    hasData: isJson && graphqlResponseHasData(bodyJson),
    hasErrors: isJson && graphqlResponseHasErrors(bodyJson),
  };
}

/**
 * GraphQL authorization-boundary tests via the synthetic Account A/B test
 * identities: cross-tenant BOLA (Account A runs an admin-supplied operation
 * targeting a resource owned by Account B) and BFLA (Account B, the
 * lower-privileged identity, runs an admin-supplied operation that should
 * only be reachable by an elevated role). Every operation is admin-supplied
 * verbatim — this never guesses or generates a GraphQL query/mutation body.
 *
 * A read-only (query) operation runs as a SAFE_ACTIVE check. An operation the
 * admin flags as a mutation is state-changing and only ever runs when
 * mutatingAuthzTestsAuthorized is also true (same two-flag gating as
 * mutating-authz-tests.ts), routed through the same
 * 'authorized_mutating_authz_test'-class production-safety-guard purpose,
 * which independently hard-blocks checkout/payment/webhook/order paths.
 */
export async function runGraphqlAuthorizationChecks(input: {
  baseUrl: string;
  approvedScope: string[];
  graphqlEndpointPath: string;
  authConfig: ApiAuthzStoredConfig;
  mutatingAuthzTestsAuthorized: boolean;
}) {
  const findings: GraphqlAuthzFinding[] = [];
  const tested: Array<Record<string, unknown>> = [];
  let requestsSent = 0;

  const base = new URL(input.baseUrl);
  const policy: NetworkPolicy = { allowedHostPatterns: input.approvedScope, allowPrivateNetworks: isLabHostAllowed(base.hostname) };
  const cfg = input.authConfig;
  const gqlUrl = resolveApprovedApiUrl(base, input.graphqlEndpointPath, input.approvedScope);

  const headersA = buildAuthHeadersForIdentity(cfg, 'A');
  const headersB = buildAuthHeadersForIdentity(cfg, 'B');
  const hasB = Object.keys(headersB).length > 0;

  const tokenA = cfg.ownerBearerToken;
  const tokenB = cfg.otherTenantBearerToken;
  const claimsA = inspectJwtClaims(tokenA);
  const claimsB = inspectJwtClaims(tokenB);
  const sameRawToken = Boolean(tokenA && tokenB && tokenA.replace(/^Bearer\s+/i, '').trim() === tokenB.replace(/^Bearer\s+/i, '').trim());
  const sameJwtSub = Boolean(claimsA.sub && claimsB.sub && claimsA.sub === claimsB.sub);
  const distinctIdentities = hasB && !sameRawToken && !sameJwtSub;

  if (hasB && !distinctIdentities) {
    findings.push({
      code: 'API_IDENTITIES_NOT_DISTINCT',
      title: 'Account A and Account B resolve to the same identity',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      classification: 'INFORMATIONAL',
      description: 'Account A and Account B supplied the same token or JWT subject. GraphQL cross-tenant authorization checks cannot be verified without two distinct test accounts.',
      recommendation: 'Configure two separate, distinct test accounts (Account A and Account B) and re-test.',
      evidence: { sameRawToken, sameJwtSub },
    });
  }

  // 1. Cross-tenant BOLA: Account A runs an operation targeting Account B's resource.
  if (cfg.graphqlCrossTenantOperation && hasB && distinctIdentities) {
    const isMutation = Boolean(cfg.graphqlCrossTenantOperationIsMutation);
    if (isMutation && !input.mutatingAuthzTestsAuthorized) {
      findings.push({
        code: 'GRAPHQL_MUTATING_CHECK_NOT_AUTHORIZED',
        title: 'Cross-tenant GraphQL mutation check was not run',
        severity: 'INFORMATIONAL',
        confidence: 'HIGH',
        classification: 'INFORMATIONAL',
        description: 'The configured cross-tenant GraphQL operation is flagged as a mutation. Mutating GraphQL checks require the separate mutatingAuthzTestsAuthorized confirmation in addition to the API_GRAPHQL_AUTHZ_TESTS module tag; that confirmation was not granted, so no mutating request was sent.',
        recommendation: 'Grant mutatingAuthzTestsAuthorized if this is a non-production environment where the owner authorized mutating authorization-boundary probes.',
        evidence: {},
      });
    } else {
      try {
        const purpose = isMutation ? 'authorized_graphql_mutating_authz_test' : 'graphql_authz_query_test';
        const res = await runGraphqlOperation(gqlUrl, policy, headersA, cfg.graphqlCrossTenantOperation, purpose);
        requestsSent += 1;
        tested.push({ check: 'graphql_cross_tenant', path: redactedPath(input.graphqlEndpointPath), status: res.status, isMutation });
        if (res.status >= 200 && res.status < 300 && res.hasData) {
          if (!res.hasErrors) {
            findings.push({
              code: 'GRAPHQL_CROSS_TENANT_OBJECT_ACCESS',
              title: 'Cross-tenant GraphQL object/function access was permitted',
              severity: 'CRITICAL',
              confidence: 'HIGH',
              classification: 'CONFIRMED',
              endpoint: redactedPath(input.graphqlEndpointPath),
              method: 'POST',
              description: `Account A executed the admin-supplied GraphQL ${isMutation ? 'mutation' : 'query'} targeting Account B's resource and received a non-null "data" payload with no errors (HTTP ${res.status}).`,
              recommendation: 'Enforce object-level authorization inside every GraphQL resolver, verifying the authenticated principal owns the requested resource server-side, independent of how the client supplied the identifying argument.',
              evidence: { status: res.status, isMutation },
            });
          } else {
            findings.push({
              code: 'GRAPHQL_CROSS_TENANT_ACCESS_POTENTIAL',
              title: 'Cross-tenant GraphQL operation returned partial data alongside errors',
              severity: 'HIGH',
              confidence: 'LOW',
              classification: 'POTENTIAL',
              endpoint: redactedPath(input.graphqlEndpointPath),
              method: 'POST',
              description: `Account A's cross-tenant GraphQL ${isMutation ? 'mutation' : 'query'} returned HTTP ${res.status} with a non-null "data" payload, but the response also contained an "errors" array, so the result is ambiguous (partial field-level failure vs. a genuine authorization bypass).`,
              recommendation: 'Manually inspect the response: if the non-null data genuinely belongs to Account B, this is a confirmed cross-tenant authorization bypass.',
              evidence: { status: res.status, isMutation },
            });
          }
        }
      } catch (err) {
        tested.push({ check: 'graphql_cross_tenant', error: err instanceof Error ? err.message.slice(0, 200) : 'request failed' });
      }
    }
  } else if (!cfg.graphqlCrossTenantOperation) {
    findings.push({
      code: 'GRAPHQL_AUTHZ_OPERATION_MISSING',
      title: 'Cross-tenant GraphQL authorization check was not run',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      classification: 'INFORMATIONAL',
      description: 'No GraphQL operation (graphqlCrossTenantOperation) was configured for the cross-tenant check. This assessment never guesses a GraphQL query/mutation body.',
      recommendation: 'Configure an admin-supplied GraphQL operation that targets a resource owned by Account B to enable this check.',
      evidence: {},
    });
  }

  // 2. BFLA: Account B (lower-privileged) runs an operation that should be admin/elevated-only.
  if (cfg.graphqlAdminOperation && hasB && distinctIdentities) {
    const isMutation = Boolean(cfg.graphqlAdminOperationIsMutation);
    if (isMutation && !input.mutatingAuthzTestsAuthorized) {
      findings.push({
        code: 'GRAPHQL_MUTATING_CHECK_NOT_AUTHORIZED',
        title: 'GraphQL BFLA mutation check was not run',
        severity: 'INFORMATIONAL',
        confidence: 'HIGH',
        classification: 'INFORMATIONAL',
        description: 'The configured admin-only GraphQL operation is flagged as a mutation. Mutating GraphQL checks require the separate mutatingAuthzTestsAuthorized confirmation in addition to the API_GRAPHQL_AUTHZ_TESTS module tag; that confirmation was not granted, so no mutating request was sent.',
        recommendation: 'Grant mutatingAuthzTestsAuthorized if this is a non-production environment where the owner authorized mutating authorization-boundary probes.',
        evidence: {},
      });
    } else {
      try {
        const purpose = isMutation ? 'authorized_graphql_mutating_authz_test' : 'graphql_authz_query_test';
        const res = await runGraphqlOperation(gqlUrl, policy, headersB, cfg.graphqlAdminOperation, purpose);
        requestsSent += 1;
        tested.push({ check: 'graphql_bfla', path: redactedPath(input.graphqlEndpointPath), status: res.status, isMutation });
        if (res.status >= 200 && res.status < 300 && res.hasData && !res.hasErrors) {
          findings.push({
            code: 'GRAPHQL_BFLA_CONFIRMED',
            title: 'Lower-privileged account reached an admin/elevated-function-only GraphQL operation',
            severity: 'CRITICAL',
            confidence: 'HIGH',
            classification: 'CONFIRMED',
            endpoint: redactedPath(input.graphqlEndpointPath),
            method: 'POST',
            description: `Account B (configured as the lower-privileged test identity) executed the admin-supplied admin/elevated-only GraphQL ${isMutation ? 'mutation' : 'query'} and received a non-null "data" payload with no errors (HTTP ${res.status}).`,
            recommendation: 'Enforce function-level authorization inside the resolver by checking the authenticated principal\'s role/permission server-side before executing any admin/elevated operation.',
            evidence: { status: res.status, isMutation },
          });
        } else if (res.status >= 200 && res.status < 300 && res.hasData && res.hasErrors) {
          findings.push({
            code: 'GRAPHQL_BFLA_POTENTIAL',
            title: 'GraphQL BFLA operation returned partial data alongside errors',
            severity: 'HIGH',
            confidence: 'LOW',
            classification: 'POTENTIAL',
            endpoint: redactedPath(input.graphqlEndpointPath),
            method: 'POST',
            description: `Account B's admin-only GraphQL ${isMutation ? 'mutation' : 'query'} returned HTTP ${res.status} with a non-null "data" payload, but the response also contained an "errors" array, so the result is ambiguous.`,
            recommendation: 'Manually inspect the response to determine whether the returned data reflects a genuine function-level authorization bypass.',
            evidence: { status: res.status, isMutation },
          });
        }
      } catch (err) {
        tested.push({ check: 'graphql_bfla', error: err instanceof Error ? err.message.slice(0, 200) : 'request failed' });
      }
    }
  } else if (!cfg.graphqlAdminOperation) {
    findings.push({
      code: 'GRAPHQL_AUTHZ_OPERATION_MISSING',
      title: 'GraphQL BFLA check was not run',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      classification: 'INFORMATIONAL',
      description: 'No admin-only GraphQL operation (graphqlAdminOperation) was configured for the BFLA check. This assessment never guesses a GraphQL query/mutation body.',
      recommendation: 'Configure an admin-supplied GraphQL operation that should only be reachable by an elevated role to enable this check.',
      evidence: {},
    });
  }

  return {
    module: 'graphql_authz_tests',
    summary: findings.some((f) => f.classification === 'CONFIRMED')
      ? `GraphQL authorization tests confirmed ${findings.filter((f) => f.classification === 'CONFIRMED').length} access-control boundary violation(s).`
      : 'GraphQL authorization tests completed; no access-control boundary violations were confirmed.',
    scopeNote: `Operations were sent only to the admin-configured GraphQL endpoint using admin-supplied operation bodies against the two synthetic test-account identities. Requests sent: ${requestsSent}.`,
    requestsSent,
    tested,
    findings,
  };
}
