import { randomBytes } from 'node:crypto';
import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { isLabHostAllowed } from '../../lib/network';
import { assertSafeProductionRequest, buildAuthHeadersForIdentity } from './production-safety-guard';
import { inspectJwtClaims, redactedPath, resolveApprovedApiUrl } from './api-authz-live';
import type { ApiAuthzStoredConfig } from './website-config';

type MutatingProbe = { status: number; bytes: number; bodyJson: unknown; isJson: boolean };

type MutatingFinding = {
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

/**
 * Bounded candidate fields an attacker would try on a mass-assignment probe.
 * Privilege fields are tested separately from generic business fields so a
 * successful write can be classified as privilege escalation (far more
 * severe) vs. plain over-posting.
 */
const PRIVILEGE_FIELD_CANDIDATES: Record<string, string | boolean | string[]> = {
  role: 'admin',
  isAdmin: true,
  admin: true,
  accountType: 'admin',
  permissions: ['admin'],
};
const BUSINESS_FIELD_CANDIDATES: Record<string, string | boolean | number> = {
  verified: true,
  balance: 999999,
  price: 0,
};

function valuesEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  try {
    return JSON.stringify(a) === JSON.stringify(b);
  } catch {
    return false;
  }
}

/** Bounded, depth-limited recursive search for a field by key name in a parsed JSON response. */
function findFieldValue(value: unknown, key: string, depth = 0): unknown {
  if (depth > 6 || value === null || value === undefined) return undefined;
  if (Array.isArray(value)) {
    for (const item of value.slice(0, 50)) {
      const found = findFieldValue(item, key, depth + 1);
      if (found !== undefined) return found;
    }
    return undefined;
  }
  if (typeof value === 'object') {
    const rec = value as Record<string, unknown>;
    if (key in rec) return rec[key];
    for (const v of Object.values(rec).slice(0, 80)) {
      if (v && typeof v === 'object') {
        const found = findFieldValue(v, key, depth + 1);
        if (found !== undefined) return found;
      }
    }
  }
  return undefined;
}

async function mutatingRequest(
  url: URL,
  policy: NetworkPolicy,
  method: 'POST' | 'PUT' | 'PATCH',
  headers: Record<string, string>,
  bodyObj: Record<string, unknown>,
): Promise<MutatingProbe> {
  assertSafeProductionRequest(url.pathname + url.search, method, { purpose: 'authorized_mutating_authz_test' });
  const bodyStr = JSON.stringify(bodyObj);
  const response = await safeFetch(url.toString(), policy, {
    method,
    timeoutMs: 8_000,
    maxBytes: 64 * 1024,
    maxRedirects: 0,
    followRedirects: false,
    headers: { accept: 'application/json', 'content-type': 'application/json', ...headers },
    body: bodyStr,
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
  return { status: response.status, bytes: response.body.length, bodyJson, isJson };
}

async function readBack(url: URL, policy: NetworkPolicy, headers: Record<string, string>): Promise<MutatingProbe> {
  assertSafeProductionRequest(url.pathname + url.search, 'GET', { purpose: 'authenticated_read_only_resource' });
  const response = await safeFetch(url.toString(), policy, {
    method: 'GET',
    timeoutMs: 8_000,
    maxBytes: 64 * 1024,
    maxRedirects: 0,
    followRedirects: false,
    headers: { accept: 'application/json', ...headers },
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
  return { status: response.status, bytes: response.body.length, bodyJson, isJson };
}

/**
 * Mutating authorization-boundary tests: cross-tenant BOLA write, mass
 * assignment, privilege escalation, and BFLA. State-changing, so this is
 * gated far more strictly than every read-only authz check: the worker only
 * ever calls this with mutatingAuthzTestsAuthorized=true when BOTH the
 * MUTATING_AUTHZ_TESTS module tag AND a separate, dedicated human
 * confirmation (that this website is a non-production environment whose
 * owner authorized these probes against the synthetic Account A/B test
 * identities) are present. ProductionSafetyGuard additionally hard-blocks
 * checkout/payment/webhook/order-finalization paths no matter what. Writes
 * only ever touch the two configured test-account resources; nothing is
 * deleted and every write result is verified via an independent read-back
 * rather than trusted from the write response alone.
 */
export async function runMutatingAuthorizationChecks(input: {
  baseUrl: string;
  approvedScope: string[];
  ownerResourcePath: string;
  crossTenantResourcePath: string;
  authConfig: ApiAuthzStoredConfig;
  mutatingAuthzTestsAuthorized: boolean;
}) {
  const findings: MutatingFinding[] = [];
  const tested: Array<Record<string, unknown>> = [];
  let requestsSent = 0;

  if (!input.mutatingAuthzTestsAuthorized) {
    return {
      module: 'mutating_authz_tests',
      summary: 'Mutating authorization tests NOT_TESTED: per-website mutatingAuthzTestsAuthorized confirmation was not granted.',
      scopeNote: 'No mutating requests were sent.',
      requestsSent: 0,
      tested: [],
      findings: [] as MutatingFinding[],
    };
  }

  const base = new URL(input.baseUrl);
  const policy: NetworkPolicy = { allowedHostPatterns: input.approvedScope, allowPrivateNetworks: isLabHostAllowed(base.hostname) };
  const cfg = input.authConfig;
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
      description: 'Account A and Account B supplied the same token or JWT subject. Cross-tenant mutating checks cannot be verified without two distinct test accounts.',
      recommendation: 'Configure two separate, distinct test accounts (Account A and Account B) and re-test.',
      evidence: { sameRawToken, sameJwtSub },
    });
  }

  const method = cfg.mutatingWriteMethod ?? 'PATCH';
  const canaryFieldName = cfg.mutatingCanaryFieldName;

  // 1. Cross-tenant BOLA write: Account A attempts to mutate Account B's resource.
  if (canaryFieldName && hasB && distinctIdentities) {
    const crossUrl = resolveApprovedApiUrl(base, input.crossTenantResourcePath, input.approvedScope);
    const canaryValue = `pp-authz-canary-${randomBytes(4).toString('hex')}`;
    try {
      const writeRes = await mutatingRequest(crossUrl, policy, method, headersA, { [canaryFieldName]: canaryValue });
      requestsSent += 1;
      tested.push({ check: 'cross_tenant_write', path: redactedPath(input.crossTenantResourcePath), status: writeRes.status });
      if (writeRes.status >= 200 && writeRes.status < 300) {
        const confirm = await readBack(crossUrl, policy, headersB);
        requestsSent += 1;
        const observed = findFieldValue(confirm.bodyJson, canaryFieldName);
        if (valuesEqual(observed, canaryValue)) {
          findings.push({
            code: 'API_CROSS_TENANT_WRITE_CONFIRMED',
            title: "Cross-tenant write succeeded: Account A modified Account B's resource",
            severity: 'CRITICAL',
            confidence: 'HIGH',
            classification: 'CONFIRMED',
            endpoint: redactedPath(input.crossTenantResourcePath),
            method,
            description: `Account A sent ${method} ${redactedPath(input.crossTenantResourcePath)} with a canary value in field "${canaryFieldName}" (HTTP ${writeRes.status}), and an independent read-back as Account B confirmed the canary value was persisted.`,
            recommendation: "Enforce object-level authorization on every write: verify the authenticated principal owns the target resource server-side before applying any mutation, not just that they are logged in.",
            evidence: { field: canaryFieldName, writeStatus: writeRes.status, reversalGuidance: `A canary value was written to field "${canaryFieldName}" on this test resource; manually restore its original value.` },
          });
        } else if (writeRes.isJson || confirm.isJson) {
          findings.push({
            code: 'API_CROSS_TENANT_WRITE_POTENTIAL',
            title: 'Cross-tenant write returned success but could not be confirmed via independent read-back',
            severity: 'HIGH',
            confidence: 'LOW',
            classification: 'POTENTIAL',
            endpoint: redactedPath(input.crossTenantResourcePath),
            method,
            description: `Account A's ${method} to Account B's resource returned HTTP ${writeRes.status}, but the read-back as Account B did not show the canary value in field "${canaryFieldName}". The write may have been silently ignored, or the field may not be reflected in this read endpoint.`,
            recommendation: 'Manually verify whether this write endpoint enforces object-level authorization; a 2xx response to an unauthorized write is itself a warning sign even if this specific field could not be confirmed.',
            evidence: { field: canaryFieldName, writeStatus: writeRes.status, readBackStatus: confirm.status },
          });
        }
      }
    } catch (err) {
      tested.push({ check: 'cross_tenant_write', error: err instanceof Error ? err.message.slice(0, 200) : 'request failed' });
    }
  }

  // 2 & 3. Mass assignment + privilege escalation: Account A writes extra, undocumented fields to its own resource.
  if (canaryFieldName) {
    const ownerUrl = resolveApprovedApiUrl(base, input.ownerResourcePath, input.approvedScope);
    const canaryValue = `pp-authz-canary-${randomBytes(4).toString('hex')}`;
    const candidateFields = { [canaryFieldName]: canaryValue, ...PRIVILEGE_FIELD_CANDIDATES, ...BUSINESS_FIELD_CANDIDATES };
    try {
      const writeRes = await mutatingRequest(ownerUrl, policy, method, headersA, candidateFields);
      requestsSent += 1;
      tested.push({ check: 'mass_assignment_write', path: redactedPath(input.ownerResourcePath), status: writeRes.status });
      if (writeRes.status >= 200 && writeRes.status < 300) {
        const confirm = await readBack(ownerUrl, policy, headersA);
        requestsSent += 1;
        const acceptedPrivFields = Object.entries(PRIVILEGE_FIELD_CANDIDATES)
          .filter(([key, val]) => valuesEqual(findFieldValue(confirm.bodyJson, key), val))
          .map(([key]) => key);
        const acceptedBusinessFields = Object.entries(BUSINESS_FIELD_CANDIDATES)
          .filter(([key, val]) => valuesEqual(findFieldValue(confirm.bodyJson, key), val))
          .map(([key]) => key);

        if (acceptedPrivFields.length > 0) {
          findings.push({
            code: 'API_PRIVILEGE_ESCALATION_CONFIRMED',
            title: 'Privilege-escalation fields accepted via mass assignment',
            severity: 'CRITICAL',
            confidence: 'HIGH',
            classification: 'CONFIRMED',
            endpoint: redactedPath(input.ownerResourcePath),
            method,
            description: `Account A sent ${method} ${redactedPath(input.ownerResourcePath)} with undocumented privilege fields (${acceptedPrivFields.join(', ')}) alongside legitimate data. An independent read-back confirmed the server persisted ${acceptedPrivFields.length === 1 ? 'that field' : 'those fields'}, meaning a normal account could escalate its own privileges by simply adding extra JSON keys to a request it is already allowed to send.`,
            recommendation: 'Allow-list the exact fields each write endpoint accepts server-side (never bind the request body directly to a model/entity); require a separate, admin-only, re-authorized flow for any role/permission change.',
            evidence: { acceptedFields: acceptedPrivFields, writeStatus: writeRes.status, reversalGuidance: `Elevated field(s) ${acceptedPrivFields.join(', ')} were written to this test account; manually restore it to a non-privileged role.` },
          });
        }
        if (acceptedBusinessFields.length > 0) {
          findings.push({
            code: 'API_MASS_ASSIGNMENT_FIELD_ACCEPTED',
            title: 'Undocumented fields accepted via mass assignment',
            severity: 'HIGH',
            confidence: 'HIGH',
            classification: 'CONFIRMED',
            endpoint: redactedPath(input.ownerResourcePath),
            method,
            description: `Account A sent ${method} ${redactedPath(input.ownerResourcePath)} with undocumented fields (${acceptedBusinessFields.join(', ')}) and an independent read-back confirmed the server persisted ${acceptedBusinessFields.length === 1 ? 'that field' : 'those fields'}. The backend is binding request input directly to internal object properties instead of allow-listing expected fields.`,
            recommendation: 'Allow-list the exact fields each write endpoint accepts server-side instead of binding the full request body to an internal model.',
            evidence: { acceptedFields: acceptedBusinessFields, writeStatus: writeRes.status },
          });
        }
      }
    } catch (err) {
      tested.push({ check: 'mass_assignment_write', error: err instanceof Error ? err.message.slice(0, 200) : 'request failed' });
    }
  } else {
    findings.push({
      code: 'MUTATING_AUTHZ_CANARY_FIELD_MISSING',
      title: 'Mutating BOLA-write and mass-assignment checks were not run',
      severity: 'INFORMATIONAL',
      confidence: 'HIGH',
      classification: 'INFORMATIONAL',
      description: 'No safe, non-sensitive field name (mutatingCanaryFieldName) was configured for the mutating write checks. This assessment never guesses a field to write.',
      recommendation: 'Configure a safe field name the target accepts on a write (e.g. "nickname" or "notes") to enable cross-tenant write and mass-assignment testing.',
      evidence: {},
    });
  }

  // 4. BFLA: can Account B (the lower-privileged identity) reach an admin/elevated-only endpoint?
  if (cfg.adminOnlyEndpointPath && hasB && distinctIdentities) {
    const adminUrl = resolveApprovedApiUrl(base, cfg.adminOnlyEndpointPath, input.approvedScope);
    try {
      const res = await readBack(adminUrl, policy, headersB);
      requestsSent += 1;
      tested.push({ check: 'bfla', path: redactedPath(cfg.adminOnlyEndpointPath), status: res.status });
      if (res.status >= 200 && res.status < 300 && res.isJson) {
        findings.push({
          code: 'API_BFLA_CONFIRMED',
          title: 'Lower-privileged account reached an admin/elevated-function-only endpoint',
          severity: 'CRITICAL',
          confidence: 'HIGH',
          classification: 'CONFIRMED',
          endpoint: redactedPath(cfg.adminOnlyEndpointPath),
          method: 'GET',
          description: `Account B (configured as the lower-privileged test identity) received a non-empty JSON HTTP ${res.status} response from the admin/elevated-function-only endpoint ${redactedPath(cfg.adminOnlyEndpointPath)}.`,
          recommendation: 'Enforce function-level authorization on every privileged endpoint by checking the authenticated principal\'s role/permission server-side, independent of object-level checks.',
          evidence: { status: res.status, responseBytes: res.bytes },
        });
      }
    } catch (err) {
      tested.push({ check: 'bfla', error: err instanceof Error ? err.message.slice(0, 200) : 'request failed' });
    }
  }

  return {
    module: 'mutating_authz_tests',
    summary: findings.some((f) => f.classification === 'CONFIRMED')
      ? `Mutating authorization tests confirmed ${findings.filter((f) => f.classification === 'CONFIRMED').length} access-control boundary violation(s).`
      : 'Mutating authorization tests completed; no access-control boundary violations were confirmed.',
    scopeNote: `Writes were sent only to the two configured synthetic test-account resources (never discovered/unknown endpoints), each verified via an independent read-back. Checkout, payment, webhook, refund and order-finalization paths remain hard-blocked regardless of authorization. Requests sent: ${requestsSent}.`,
    requestsSent,
    tested,
    findings,
  };
}
