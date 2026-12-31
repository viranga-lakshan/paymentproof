import { prisma } from '@paymentproof/database';
import { randomToken, safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { randomUUID } from 'node:crypto';
import { config } from '../../config/env';
import { isLabHostAllowed } from '../../lib/network';
import { hashCallbackToken, validateSsrfCallbackBaseUrl } from '../ssrf-callback/routes';

const MAX_CANDIDATES = 3;

function xxePayload(sinkUrl: string): string {
  return `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE data [\n  <!ENTITY xxe SYSTEM "${sinkUrl}">\n]>\n<data>&xxe;</data>`;
}

/**
 * Out-of-band XML External Entity (XXE) verification. It never attempts to
 * read a local file or any real resource — the only entity target is the
 * operator-controlled public callback receiver already used by the SSRF
 * module, so a hit proves the parser resolves external entities without
 * disclosing anything about the target's filesystem or internal network.
 * Candidate endpoints are POSTed a small, well-formed XML body with an
 * `application/xml` content type; a non-XML-accepting endpoint simply
 * rejects the body (400/415/406), which is harmless and expected.
 */
export async function runSafeXxeAssessment(
  targetUrl: string,
  approvedScope: string[],
  callbackBaseUrl: string,
  organizationId: string,
  requestId: string,
  discoveredEndpoints: string[] = [],
) {
  const callbackUrl = validateSsrfCallbackBaseUrl(callbackBaseUrl);
  const token = randomToken(32);
  const tokenHash = hashCallbackToken(token);
  const callbackId = randomUUID();
  const expiresAt = new Date(Date.now() + config().SSRF_CALLBACK_TOKEN_TTL * 1000);
  const sink = new URL(token, callbackUrl.toString().replace(/\/$/, '') + '/').toString();
  await prisma.ssrfCallbackToken.create({ data: { id: callbackId, organizationId, requestId, tokenHash, expiresAt } });

  const policy: NetworkPolicy = { allowedHostPatterns: approvedScope, allowPrivateNetworks: isLabHostAllowed(new URL(targetUrl).hostname) };
  const base = new URL(targetUrl);
  const candidates = new Set<string>([base.pathname]);
  for (const ep of discoveredEndpoints) {
    if (candidates.size >= MAX_CANDIDATES) break;
    try {
      const u = new URL(ep, base);
      if (u.origin === base.origin) candidates.add(u.pathname);
    } catch { /* ignore malformed endpoint */ }
  }

  const payload = xxePayload(sink);
  const tested: Array<Record<string, string | number>> = [];
  let requestsSent = 0;

  for (const path of [...candidates].slice(0, MAX_CANDIDATES)) {
    const url = new URL(path, base).toString();
    requestsSent += 1;
    try {
      const response = await safeFetch(url, policy, {
        method: 'POST',
        timeoutMs: 6_000,
        maxBytes: 16 * 1024,
        maxRedirects: 2,
        headers: { 'content-type': 'application/xml', accept: '*/*' },
        body: payload,
      });
      tested.push({ path, status: response.status, callbackId });
    } catch {
      tested.push({ path, result: 'blocked_or_timeout', callbackId });
    }
  }

  const observed = await prisma.ssrfCallbackToken.findUnique({
    where: { id: callbackId },
    select: { hitCount: true, firstSeenAt: true, lastSeenAt: true, lastMethod: true },
  });
  const callbackReceived = Boolean(observed && observed.hitCount > 0);
  const findings = callbackReceived && observed
    ? [{
        code: 'XXE_OOB_CONFIRMED',
        title: 'XML parser resolved an attacker-controlled external entity',
        severity: 'HIGH' as const,
        confidence: 'HIGH' as const,
        description: 'A well-formed XML document declaring an external entity pointing at the operator-controlled callback receiver was POSTed to a candidate endpoint, and the callback received a valid single-use token tied to this assessment — proving the server resolves external entities in attacker-supplied XML.',
        recommendation: 'Disable external entity and DTD processing in every XML parser the application uses (e.g. set FEATURE_SECURE_PROCESSING / disallow-doctype-decl, or an equivalent safe-parsing flag for the platform), and prefer a data format that has no entity concept (JSON) wherever the integration allows.',
        evidence: {
          callbackId,
          callbackHits: observed.hitCount,
          lastMethod: observed.lastMethod ?? 'POST',
          firstSeenAt: observed.firstSeenAt?.toISOString() ?? null,
          lastSeenAt: observed.lastSeenAt?.toISOString() ?? null,
        },
      }]
    : [];

  return {
    module: 'xxe_probe_safe',
    callbackReceived,
    summary: callbackReceived
      ? 'Controlled XXE out-of-band callback was received and confirmed for this assessment.'
      : tested.length
        ? 'XML entity probes sent to candidate endpoints; no callback received (NOT_VERIFIED).'
        : 'No eligible candidate endpoints were available to probe (NOT_VERIFIED).',
    scopeNote: 'Only a well-formed XML document referencing the operator-controlled public callback URL was sent. No local file path or internal/private address was ever referenced in the entity declaration.',
    testedParameters: tested.length,
    requestsSent,
    tested,
    findings,
    callbackId,
    callbackExpiresAt: expiresAt.toISOString(),
  };
}
