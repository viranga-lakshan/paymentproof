import { randomUUID } from 'node:crypto';
import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { isLabHostAllowed } from '../../lib/network';

type RedirectFinding = {
  code: string;
  title: string;
  severity: 'HIGH' | 'MEDIUM' | 'LOW';
  confidence: 'HIGH' | 'MEDIUM';
  description: string;
  recommendation: string;
  evidence: Record<string, string | number | boolean>;
};

const REDIRECT_PARAM = /^(?:redirect|redirect_uri|redirect_url|return|return_to|return_url|returnUrl|next|continue|goto|url|dest|destination|target|forward)$/i;
const MAX_CANDIDATES = 4;

function redactedUrl(input: URL): string {
  const u = new URL(input);
  for (const key of u.searchParams.keys()) u.searchParams.set(key, '[REDACTED]');
  return u.toString();
}

/**
 * Active open-redirect confirmation. The canary destination uses the `.invalid`
 * TLD, which RFC 2606 reserves as guaranteed-never-resolvable, and
 * `followRedirects: false` is used so this module never actually connects
 * anywhere but the approved target itself — it only reads the raw Location
 * header the target sent back, to confirm it echoed the attacker-controlled
 * value unvalidated.
 */
export async function runSafeOpenRedirectAssessment(targetUrl: string, approvedScope: string[]) {
  const policy: NetworkPolicy = { allowedHostPatterns: approvedScope, allowPrivateNetworks: isLabHostAllowed(new URL(targetUrl).hostname) };
  const seed = await safeFetch(targetUrl, policy, {
    method: 'GET', timeoutMs: 8_000, maxBytes: 512 * 1024, maxRedirects: 3,
    headers: { accept: 'text/html,*/*' },
  });
  const seedUrl = new URL(seed.url);
  const html = seed.body.toString('utf8');
  const candidates = new Map<string, URL>();
  if ([...seedUrl.searchParams.keys()].some((k) => REDIRECT_PARAM.test(k))) candidates.set(seedUrl.toString(), seedUrl);
  for (const match of html.matchAll(/(?:href|action)\s*=\s*["']([^"'#]+)["']/gi)) {
    if (candidates.size >= MAX_CANDIDATES * 2) break;
    try {
      const u = new URL(match[1]!, seedUrl);
      if (u.origin === seedUrl.origin && [...u.searchParams.keys()].some((k) => REDIRECT_PARAM.test(k))) candidates.set(u.toString(), u);
    } catch { /* Ignore malformed links. */ }
  }

  const findings: RedirectFinding[] = [];
  const tested: Array<Record<string, string | number>> = [];
  let requestsSent = 1;
  let testedParameters = 0;

  for (const candidate of [...candidates.values()].slice(0, MAX_CANDIDATES)) {
    const key = [...candidate.searchParams.keys()].find((name) => REDIRECT_PARAM.test(name));
    if (!key) continue;
    testedParameters += 1;
    const marker = `ppredirect-${randomUUID().replaceAll('-', '')}`;
    const canary = `https://${marker}.invalid/evidence-marker`;
    const probeUrl = new URL(candidate);
    probeUrl.searchParams.set(key, canary);
    const safeUrl = redactedUrl(candidate);
    try {
      const response = await safeFetch(probeUrl.toString(), policy, {
        method: 'GET', timeoutMs: 6_000, maxBytes: 16 * 1024, maxRedirects: 0, followRedirects: false,
        headers: { accept: 'text/html,*/*' },
      });
      requestsSent += 1;
      const location = response.headers.location;
      if (response.status >= 300 && response.status < 400 && location) {
        let resolvedLocation: URL | null = null;
        try { resolvedLocation = new URL(location, probeUrl); } catch { resolvedLocation = null; }
        const confirmed = Boolean(resolvedLocation && (resolvedLocation.hostname === `${marker}.invalid` || resolvedLocation.toString().includes(marker)));
        if (confirmed) {
          findings.push({
            code: 'OPEN_REDIRECT_CONFIRMED',
            title: 'Unvalidated redirect target actively confirmed',
            severity: 'MEDIUM',
            confidence: 'HIGH',
            description: `Setting "${key}" to an attacker-controlled URL caused the server to issue an HTTP ${response.status} redirect whose Location header pointed at that same attacker-controlled destination.`,
            recommendation: 'Restrict redirect targets to relative paths or an explicit server-side allow-list of destination hosts; never redirect to a client-supplied absolute URL.',
            evidence: { url: safeUrl, parameter: key, status: response.status },
          });
        } else {
          tested.push({ url: safeUrl, parameter: key, result: 'redirected_but_target_rewritten', status: response.status });
        }
      } else {
        tested.push({ url: safeUrl, parameter: key, result: 'no_redirect_issued', status: response.status });
      }
    } catch {
      tested.push({ url: safeUrl, parameter: key, error: 'Probe blocked, timed out, or endpoint unavailable' });
    }
  }

  return {
    module: 'open_redirect_active_safe',
    summary: testedParameters
      ? 'Active open-redirect confirmation completed on discovered redirect-style parameters'
      : 'No eligible redirect-style GET parameters were discovered',
    scopeNote: 'This check only reads the Location header the target itself returns; it never connects to the attacker-controlled canary destination (a non-resolvable .invalid hostname) and never follows the redirect.',
    testedParameters,
    requestsSent,
    tested,
    findings,
  };
}
