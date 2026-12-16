import { prisma } from '@paymentproof/database';
import { randomToken, safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { randomUUID } from 'node:crypto';
import { config } from '../../config/env';
import { isLabHostAllowed } from '../../lib/network';
import { hashCallbackToken, validateSsrfCallbackBaseUrl } from '../ssrf-callback/routes';

const SSRF_PARAM = /^(url|uri|src|source|dest|destination|redirect|return|callback|webhook|image|avatar|feed|fetch|proxy|endpoint|link)$/i;
const MAX_CANDIDATES = 3;

function redactedUrl(input: URL): string {
  const u = new URL(input);
  for (const key of u.searchParams.keys()) u.searchParams.set(key, '[REDACTED]');
  return u.toString();
}

/**
 * Sends a unique public callback URL only to approved GET query parameters.
 * It never targets loopback, private, link-local, cloud metadata or arbitrary
 * internal addresses; all target traffic uses safeFetch and the approved host policy.
 */
export async function runSafeSsrfCallbackAssessment(
  targetUrl: string,
  approvedScope: string[],
  callbackBaseUrl: string,
  organizationId: string,
  requestId: string,
) {
  const callbackUrl = validateSsrfCallbackBaseUrl(callbackBaseUrl);
  const token = randomToken(32);
  const tokenHash = hashCallbackToken(token);
  const callbackId = randomUUID();
  const expiresAt = new Date(Date.now() + config().SSRF_CALLBACK_TOKEN_TTL * 1000);
  const sink = new URL(token, callbackUrl.toString().replace(/\/$/, '') + '/').toString();
  await prisma.ssrfCallbackToken.create({
    data: { id: callbackId, organizationId, requestId, tokenHash, expiresAt },
  });
  const policy: NetworkPolicy = { allowedHostPatterns: approvedScope, allowPrivateNetworks: isLabHostAllowed(new URL(targetUrl).hostname) };
  const seed = await safeFetch(targetUrl, policy, {
    method: 'GET', timeoutMs: 8_000, maxBytes: 512 * 1024, maxRedirects: 3,
    headers: { accept: 'text/html,*/*' },
  }).catch(async (error) => {
    await prisma.ssrfCallbackToken.delete({ where: { id: callbackId } }).catch(() => undefined);
    throw error;
  });
  const seedUrl = new URL(seed.url);
  const html = seed.body.toString('utf8');
  const candidates = new Map<string, URL>();
  if ([...seedUrl.searchParams.keys()].some((key) => SSRF_PARAM.test(key))) candidates.set(seedUrl.toString(), seedUrl);
  for (const match of html.matchAll(/href\s*=\s*["']([^"'#]+)["']/gi)) {
    if (candidates.size >= MAX_CANDIDATES * 2) break;
    try {
      const candidate = new URL(match[1]!, seedUrl);
      if (candidate.origin === seedUrl.origin && [...candidate.searchParams.keys()].some((key) => SSRF_PARAM.test(key))) {
        candidates.set(candidate.toString(), candidate);
      }
    } catch { /* Ignore malformed links. */ }
  }

  const tested: Array<Record<string, string | number>> = [];
  let requestsSent = 1;
  for (const candidate of [...candidates.values()].slice(0, MAX_CANDIDATES)) {
    const key = [...candidate.searchParams.keys()].find((name) => SSRF_PARAM.test(name));
    if (!key) continue;
    const probe = new URL(candidate);
    probe.searchParams.set(key, sink);
    requestsSent += 1;
    try {
      const response = await safeFetch(probe.toString(), policy, {
        method: 'GET', timeoutMs: 6_000, maxBytes: 128 * 1024, maxRedirects: 2,
        headers: { accept: 'text/html,*/*' },
      });
      tested.push({ url: redactedUrl(candidate), parameter: key, status: response.status, callbackId });
    } catch {
      tested.push({ url: redactedUrl(candidate), parameter: key, result: 'blocked_or_timeout', callbackId });
    }
  }
  const observed = await prisma.ssrfCallbackToken.findUnique({
    where: { id: callbackId },
    select: { hitCount: true, firstSeenAt: true, lastSeenAt: true, lastMethod: true },
  });
  const callbackReceived = Boolean(observed && observed.hitCount > 0);
  const findings = callbackReceived && observed
    ? [{
        code: 'SSRF_CALLBACK_CONFIRMED',
        title: 'Server-side request reached the controlled callback receiver',
        severity: 'HIGH' as const,
        confidence: 'HIGH' as const,
        description: 'The operator-controlled external callback endpoint received a valid single-use callback token associated with this assessment.',
        recommendation: 'Trace the affected URL-fetch feature, enforce destination allowlists, reject private/loopback/link-local/metadata addresses after DNS resolution, and validate every redirect hop.',
        evidence: {
          callbackId,
          callbackHits: observed.hitCount,
          lastMethod: observed.lastMethod ?? 'GET',
          firstSeenAt: observed.firstSeenAt?.toISOString() ?? null,
          lastSeenAt: observed.lastSeenAt?.toISOString() ?? null,
        },
      }]
    : [];

  return {
    module: 'ssrf_callback_safe',
    callbackReceived,
    summary: callbackReceived
      ? 'Controlled SSRF callback was received and confirmed for this assessment.'
      : tested.length
        ? 'Unique external callback probes sent to eligible public GET parameters; no callback received yet (NOT_VERIFIED).'
        : 'No eligible public GET URL-like parameters were discovered (NOT_VERIFIED).',
    scopeNote: 'Only the operator-controlled public callback URL was supplied. No internal/private IP, loopback, link-local or metadata address was probed. GET requests only; no forms or state-changing methods.',
    testedParameters: tested.length,
    requestsSent,
    tested,
    findings,
    callbackId,
    callbackExpiresAt: expiresAt.toISOString(),
  };
}
