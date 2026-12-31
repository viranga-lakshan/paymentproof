import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { assertSafeProductionRequest } from './production-safety-guard';

type RateLimitFinding = {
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

/** Endpoints where missing rate limiting is most impactful: auth, account, and sensitive-data paths. */
const SENSITIVE_ENDPOINT_RE =
  /\/(login|signin|sign-in|auth|register|signup|sign-up|forgot-password|reset-password|orders?|invoices?|payments?|billing|accounts?|customers?|users?|me|profile)\b/i;

const BURST_SIZE = 12;
const BACKOFF_MS = 2_000;

function pickCandidateEndpoints(candidateEndpoints: string[], max: number): string[] {
  const unique = [...new Set(candidateEndpoints.map((e) => e.split('?')[0] || '/').filter((e) => e.startsWith('/')))];
  const sensitive = unique.filter((e) => SENSITIVE_ENDPOINT_RE.test(e));
  const chosen = sensitive.length > 0 ? sensitive : unique;
  return chosen.slice(0, max);
}

/**
 * Bounded API rate-limit probe: fires a small, fixed burst (12 requests, not
 * configurable upward) of GET requests at a single discovered endpoint per
 * run and checks whether 429/Retry-After throttling kicks in. This is a
 * behavior OBSERVATION, never a load test or denial-of-service attempt — the
 * burst size is deliberately small and a backoff pause follows every probed
 * endpoint regardless of outcome, respecting "never risk taking a store
 * offline". At most 2 endpoints are probed per run.
 */
export async function runApiRateLimitProbe(input: {
  targetUrl: string;
  policy: NetworkPolicy;
  candidateEndpoints: string[];
}) {
  const findings: RateLimitFinding[] = [];
  const tested: Array<Record<string, unknown>> = [];
  let requestsSent = 0;
  const base = new URL(input.targetUrl);
  const endpoints = pickCandidateEndpoints(input.candidateEndpoints, 2);

  if (endpoints.length === 0) {
    return {
      module: 'api_rate_limit_probe',
      summary: 'API rate-limit probe NOT_TESTED: no candidate endpoints were discovered.',
      scopeNote: 'No requests were sent.',
      requestsSent: 0,
      tested: [],
      findings: [] as RateLimitFinding[],
    };
  }

  for (const endpoint of endpoints) {
    const url = new URL(endpoint, base);
    let sawThrottle = false;
    let sawRetryAfter = false;
    let statuses: number[] = [];
    try {
      for (let i = 0; i < BURST_SIZE; i += 1) {
        assertSafeProductionRequest(url.pathname + url.search, 'GET', { purpose: 'authenticated_read_only_resource' });
        const res = await safeFetch(url.toString(), input.policy, {
          method: 'GET',
          timeoutMs: 4_000,
          maxBytes: 8 * 1024,
          maxRedirects: 0,
          followRedirects: false,
          headers: { accept: '*/*' },
        }).catch(() => null);
        requestsSent += 1;
        if (!res) continue;
        statuses.push(res.status);
        if (res.status === 429) sawThrottle = true;
        if (res.headers['retry-after'] !== undefined) sawRetryAfter = true;
      }
      tested.push({ endpoint, requestsInBurst: BURST_SIZE, statuses, sawThrottle, sawRetryAfter });
      if (!sawThrottle && !sawRetryAfter && SENSITIVE_ENDPOINT_RE.test(endpoint)) {
        findings.push({
          code: 'API_NO_RATE_LIMITING_OBSERVED',
          title: 'No rate limiting observed on a sensitive endpoint under a bounded request burst',
          severity: 'MEDIUM',
          confidence: 'LOW',
          classification: 'POTENTIAL',
          endpoint,
          method: 'GET',
          description: `A bounded burst of ${BURST_SIZE} GET requests to ${endpoint} produced no HTTP 429 response and no Retry-After header. This does not prove the absence of rate limiting (a higher threshold may exist beyond this bounded, non-DoS probe), but no throttling signal was observed.`,
          recommendation: 'Apply rate limiting to authentication, account, and other sensitive endpoints to slow credential stuffing, enumeration, and scraping; confirm the limit activates well below a level that would affect legitimate users.',
          evidence: { burstSize: BURST_SIZE, statuses },
        });
      } else if (sawThrottle || sawRetryAfter) {
        findings.push({
          code: 'API_RATE_LIMITING_OBSERVED',
          title: 'Rate limiting observed on a bounded request burst',
          severity: 'INFORMATIONAL',
          confidence: 'HIGH',
          classification: 'INFORMATIONAL',
          endpoint,
          method: 'GET',
          description: `A bounded burst of ${BURST_SIZE} GET requests to ${endpoint} triggered ${sawThrottle ? 'an HTTP 429 response' : 'a Retry-After header'}, indicating rate limiting is active.`,
          recommendation: 'No action required for this endpoint; rate limiting is functioning.',
          evidence: { burstSize: BURST_SIZE, statuses },
        });
      }
    } catch (err) {
      tested.push({ endpoint, error: err instanceof Error ? err.message.slice(0, 200) : 'request failed' });
    }
    // Backoff pause after every probed endpoint, regardless of outcome, so this
    // bounded observation never contributes to sustained load on the target.
    await new Promise((resolve) => setTimeout(resolve, BACKOFF_MS));
  }

  return {
    module: 'api_rate_limit_probe',
    summary: findings.some((f) => f.code === 'API_NO_RATE_LIMITING_OBSERVED')
      ? `API rate-limit probe observed no throttling signal on ${findings.filter((f) => f.code === 'API_NO_RATE_LIMITING_OBSERVED').length} sensitive endpoint(s).`
      : 'API rate-limit probe completed; throttling was observed or no sensitive endpoint was available to probe.',
    scopeNote: `Bounded, fixed-size (${BURST_SIZE}-request) bursts against at most 2 discovered endpoints, each followed by a ${BACKOFF_MS / 1000}s backoff pause. This is a behavior observation, never a load test. Requests sent: ${requestsSent}.`,
    requestsSent,
    tested,
    findings,
  };
}
