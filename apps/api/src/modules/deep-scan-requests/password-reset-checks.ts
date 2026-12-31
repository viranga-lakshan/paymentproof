import { randomUUID } from 'node:crypto';
import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { isLabHostAllowed } from '../../lib/network';
import { assertSafeProductionRequest } from './production-safety-guard';

type ResetFinding = {
  code: string;
  title: string;
  severity: 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  classification: 'CONFIRMED' | 'POTENTIAL' | 'INFORMATIONAL' | 'NOT_TESTED';
  endpoint?: string;
  method?: string;
  description: string;
  recommendation: string;
  evidence: Record<string, unknown>;
};

type ResetProbe = { status: number; bytes: number; bodyText: string; bodyJson: unknown };

const TOKEN_FIELD_NAMES = ['token', 'resettoken', 'reset_token', 'code', 'otp'];

function findTokenLikeValue(value: unknown, depth = 0): string | null {
  if (depth > 5 || value === null || value === undefined) return null;
  if (Array.isArray(value)) {
    for (const item of value.slice(0, 20)) {
      const found = findTokenLikeValue(item, depth + 1);
      if (found) return found;
    }
    return null;
  }
  if (typeof value === 'object') {
    const rec = value as Record<string, unknown>;
    for (const [k, v] of Object.entries(rec)) {
      if (TOKEN_FIELD_NAMES.includes(k.toLowerCase()) && typeof v === 'string' && v.length > 0) return v;
    }
    for (const v of Object.values(rec).slice(0, 20)) {
      if (v && typeof v === 'object') {
        const found = findTokenLikeValue(v, depth + 1);
        if (found) return found;
      }
    }
  }
  return null;
}

async function requestReset(
  url: URL,
  policy: NetworkPolicy,
  emailField: string,
  email: string,
  extraHeaders: Record<string, string> = {},
): Promise<ResetProbe> {
  assertSafeProductionRequest(url.pathname + url.search, 'POST', { purpose: 'password_reset_request' });
  const response = await safeFetch(url.toString(), policy, {
    method: 'POST',
    timeoutMs: 8_000,
    maxBytes: 32 * 1024,
    maxRedirects: 0,
    followRedirects: false,
    headers: { accept: 'application/json', 'content-type': 'application/json', ...extraHeaders },
    body: JSON.stringify({ [emailField]: email }),
  });
  const bodyText = response.body.toString('utf8');
  let bodyJson: unknown = null;
  try {
    bodyJson = JSON.parse(bodyText);
  } catch {
    bodyJson = null;
  }
  return { status: response.status, bytes: response.body.length, bodyText, bodyJson };
}

/**
 * Password-reset flow checks: SAFE_ACTIVE tier. Every request only ever
 * requests a reset *token/email*, never completes a reset or changes a
 * password, and only ever targets the synthetic Account A test email (or a
 * deliberately nonexistent address for enumeration testing) — never a real
 * customer or admin account. Token-reuse/replay after actual completion is
 * intentionally NOT tested here, because proving it would require completing
 * a real password change against the test account, desynchronizing the
 * stored test credentials from the live account; that is left as a manual
 * follow-up and reported as NOT_TESTED rather than silently skipped.
 */
export async function runPasswordResetChecks(input: {
  baseUrl: string;
  approvedScope: string[];
  passwordResetRequestPath: string;
  passwordResetEmailField?: string;
  accountAEmail?: string;
}) {
  const findings: ResetFinding[] = [];
  const tested: Array<Record<string, unknown>> = [];
  let requestsSent = 0;

  findings.push({
    code: 'PASSWORD_RESET_REPLAY_NOT_TESTED',
    title: 'Reset-token reuse/replay after completion was not tested',
    severity: 'INFORMATIONAL',
    confidence: 'HIGH',
    classification: 'NOT_TESTED',
    description: 'Verifying that a used reset token cannot be replayed requires actually completing a password reset, which would change the synthetic test account\'s password and desynchronize it from the stored test credentials used by every other authorization check against this website. This assessment does not perform that mutation automatically.',
    recommendation: 'Manually verify that a reset token becomes permanently invalid immediately after first use, and that it cannot be replayed to set a different password.',
    evidence: {},
  });

  if (!input.accountAEmail) {
    return {
      module: 'password_reset_checks',
      summary: 'Password-reset checks NOT_TESTED: no Account A test email configured.',
      scopeNote: 'No requests were sent.',
      requestsSent: 0,
      tested: [],
      findings,
    };
  }

  const base = new URL(input.baseUrl);
  const policy: NetworkPolicy = { allowedHostPatterns: input.approvedScope, allowPrivateNetworks: isLabHostAllowed(base.hostname) };
  const url = new URL(input.passwordResetRequestPath, base);
  if (url.origin !== base.origin) {
    throw new Error('Password-reset request path must be same-origin as the approved target');
  }
  const emailField = input.passwordResetEmailField || 'email';
  const nonexistentEmail = `pp-nonexistent-${randomUUID().replaceAll('-', '').slice(0, 12)}@paymentproof-test.invalid`;

  // (a) User enumeration via response difference.
  try {
    const realRes = await requestReset(url, policy, emailField, input.accountAEmail);
    requestsSent += 1;
    const fakeRes = await requestReset(url, policy, emailField, nonexistentEmail);
    requestsSent += 1;
    tested.push({ check: 'user_enumeration', realStatus: realRes.status, fakeStatus: fakeRes.status });

    const statusDiffers = realRes.status !== fakeRes.status;
    const lengthDiffersSignificantly = Math.abs(realRes.bytes - fakeRes.bytes) > 8 && (realRes.bytes === 0 || fakeRes.bytes === 0 || Math.abs(realRes.bytes - fakeRes.bytes) / Math.max(realRes.bytes, fakeRes.bytes, 1) > 0.25);
    const distinguishingText = /\b(no account|not found|does ?n[o']?t exist|no user|unknown (email|user))\b/i.test(fakeRes.bodyText) && !/\b(no account|not found|does ?n[o']?t exist|no user|unknown (email|user))\b/i.test(realRes.bodyText);

    if (statusDiffers || lengthDiffersSignificantly || distinguishingText) {
      findings.push({
        code: 'PASSWORD_RESET_USER_ENUMERATION',
        title: 'Password-reset endpoint reveals whether an account exists',
        severity: 'MEDIUM',
        confidence: statusDiffers || distinguishingText ? 'HIGH' : 'MEDIUM',
        classification: 'CONFIRMED',
        endpoint: input.passwordResetRequestPath,
        method: 'POST',
        description: `Requesting a password reset for a known account returned HTTP ${realRes.status} (${realRes.bytes} bytes), while a request for a deliberately nonexistent email returned HTTP ${fakeRes.status} (${fakeRes.bytes} bytes). An attacker can use this difference to enumerate valid customer accounts.`,
        recommendation: 'Always return an identical response (status, body shape, and approximate timing) regardless of whether the submitted email exists; perform the enumeration-sensitive lookup asynchronously after responding.',
        evidence: { realStatus: realRes.status, realBytes: realRes.bytes, fakeStatus: fakeRes.status, fakeBytes: fakeRes.bytes },
      });
    } else {
      findings.push({
        code: 'PASSWORD_RESET_NO_ENUMERATION_OBSERVED',
        title: 'No user-enumeration difference observed on password-reset endpoint',
        severity: 'INFORMATIONAL',
        confidence: 'MEDIUM',
        classification: 'INFORMATIONAL',
        description: 'The password-reset endpoint returned the same status and a similarly-sized response for both a known and a nonexistent account email.',
        recommendation: 'No action needed based on this check alone; this does not rule out a timing-based enumeration side channel.',
        evidence: { realStatus: realRes.status, fakeStatus: fakeRes.status },
      });
    }

    // (c) Weak/predictable reset-token shape, only if the endpoint happens to echo a token in its own JSON response.
    const tokenA = findTokenLikeValue(realRes.bodyJson);
    if (tokenA) {
      const secondRes = await requestReset(url, policy, emailField, input.accountAEmail);
      requestsSent += 1;
      const tokenA2 = findTokenLikeValue(secondRes.bodyJson);
      if (tokenA2) {
        const bothNumeric = /^\d+$/.test(tokenA) && /^\d+$/.test(tokenA2);
        const tooShort = tokenA.length < 20;
        const sequential = bothNumeric && Math.abs(Number(tokenA2) - Number(tokenA)) <= 10;
        if (tooShort || sequential) {
          findings.push({
            code: 'PASSWORD_RESET_TOKEN_WEAK_FORMAT',
            title: 'Password-reset token appears short or predictable',
            severity: 'HIGH',
            confidence: 'MEDIUM',
            classification: 'POTENTIAL',
            endpoint: input.passwordResetRequestPath,
            method: 'POST',
            description: `The password-reset endpoint returned a reset token directly in its JSON response. Two consecutive tokens were ${tokenA.length} and ${tokenA2.length} characters${sequential ? ' and appear numerically sequential' : ''}, which suggests the token space may be small or predictable enough to brute-force or guess.`,
            recommendation: 'Use a cryptographically random reset token of at least 128 bits of entropy, never return it in an API response (deliver it only via the verified email channel), and invalidate it after a short expiry or first use.',
            evidence: { tokenLength: tokenA.length, secondTokenLength: tokenA2.length, numericAndSequential: sequential },
          });
        }
      }
    }
  } catch (err) {
    tested.push({ check: 'user_enumeration', error: err instanceof Error ? err.message.slice(0, 200) : 'request failed' });
  }

  // (b) Host-header injection into any reset-link-bearing response.
  try {
    const canaryHost = 'pp-host-header-canary.invalid';
    const spoofedRes = await requestReset(url, policy, emailField, input.accountAEmail, { host: canaryHost, 'x-forwarded-host': canaryHost });
    requestsSent += 1;
    tested.push({ check: 'host_header_injection', status: spoofedRes.status });
    if (spoofedRes.bodyText.toLowerCase().includes(canaryHost)) {
      findings.push({
        code: 'PASSWORD_RESET_HOST_HEADER_INJECTION',
        title: 'Password-reset response reflects an attacker-controlled Host header',
        severity: 'HIGH',
        confidence: 'HIGH',
        classification: 'CONFIRMED',
        endpoint: input.passwordResetRequestPath,
        method: 'POST',
        description: `A spoofed Host/X-Forwarded-Host header ("${canaryHost}") was reflected back in the password-reset response, indicating the application builds its reset link from the request's Host header rather than a fixed, trusted value.`,
        recommendation: 'Build reset/verification links from a fixed, server-side-configured base URL, never from the incoming Host or X-Forwarded-Host header.',
        evidence: { canaryHost },
      });
    }
  } catch (err) {
    tested.push({ check: 'host_header_injection', error: err instanceof Error ? err.message.slice(0, 200) : 'request failed' });
  }

  return {
    module: 'password_reset_checks',
    summary: findings.some((f) => f.classification === 'CONFIRMED')
      ? `Password-reset checks confirmed ${findings.filter((f) => f.classification === 'CONFIRMED').length} issue(s).`
      : 'Password-reset checks completed; no confirmed issues.',
    scopeNote: `Only token-issuance requests were sent (never a completed reset); targeted the synthetic Account A email and a deliberately nonexistent address only. Requests sent: ${requestsSent}.`,
    requestsSent,
    tested,
    findings,
  };
}
