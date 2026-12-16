import { prisma } from '@paymentproof/database';
import { randomToken, sha256Hex, safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { randomUUID } from 'node:crypto';
import { isIP } from 'node:net';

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
  const callbackUrl = new URL(callbackBaseUrl);
  if (
    callbackUrl.protocol !== 'https:' ||
    isIP(callbackUrl.hostname) ||
    callbackUrl.hostname === 'localhost' ||
    callbackUrl.hostname.endsWith('.localhost') ||
    callbackUrl.hostname.endsWith('.local') ||
    callbackUrl.username ||
    callbackUrl.password ||
    callbackUrl.search ||
    callbackUrl.hash ||
    !callbackUrl.pathname.replace(/\/$/, '').endsWith('/api/v1/ssrf-callback')
  ) {
    throw new Error('SSRF_CALLBACK_BASE_URL must be a public HTTPS URL ending in /api/v1/ssrf-callback');
  }
  const token = randomToken(32);
  const tokenHash = sha256Hex(token);
  const callbackId = randomUUID();
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
  const sink = new URL(token, callbackUrl.toString().replace(/\/$/, '') + '/').toString();
  await prisma.ssrfCallbackToken.create({
    data: { id: callbackId, organizationId, requestId, tokenHash, expiresAt },
  });
  const policy: NetworkPolicy = { allowedHostPatterns: approvedScope, allowPrivateNetworks: false };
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
  return {
    module: 'ssrf_callback_safe',
    summary: tested.length
      ? 'Unique external callback probes sent to eligible public GET parameters; callback observations are recorded asynchronously.'
      : 'No eligible public GET URL-like parameters were discovered.',
    scopeNote: 'Only the operator-controlled public callback URL was supplied. No internal/private IP, loopback, link-local or metadata address was probed. GET requests only; no forms or state-changing methods.',
    testedParameters: tested.length,
    requestsSent,
    tested,
    findings: [],
    callbackId,
    callbackExpiresAt: expiresAt.toISOString(),
  };
}
