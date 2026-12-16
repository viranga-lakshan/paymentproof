import { randomUUID } from 'node:crypto';
import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';

type ReflectionFinding = {
  code: string;
  title: string;
  severity: 'HIGH' | 'MEDIUM' | 'LOW';
  confidence: 'HIGH' | 'MEDIUM';
  description: string;
  recommendation: string;
  evidence: Record<string, string | number | boolean>;
};

const SENSITIVE_PARAM = /^(token|access_token|refresh_token|auth|authorization|password|passwd|secret|api[_-]?key|key|signature|sig|session|sessionid|csrf|nonce|code)$/i;\nconst SIDE_EFFECT_PARAM = /^(action|approve|cancel|checkout|confirm|delete|execute|logout|order|payment|purchase|remove|reset|revoke|send|submit|transfer|unsubscribe)$/i;
const MAX_CANDIDATES = 4;
const MAX_PARAMETERS = 5;
const MAX_BODY_BYTES = 256 * 1024;

function redactUrl(input: URL): string {
  const url = new URL(input);
  for (const key of url.searchParams.keys()) url.searchParams.set(key, '[REDACTED]');
  return url.toString();
}

function probeUrl(source: URL, key: string, payload: string): URL {
  const url = new URL(source);
  url.searchParams.set(key, payload);
  return url;
}

/**
 * Safe reflected-input verification. The probe contains a unique inert custom
 * HTML element, never script, event handlers, javascript: URLs or executable
 * expressions. It detects raw HTML reflection only; it does not execute
 * JavaScript or prove browser exploitability.
 */
export async function runSafeReflectedXssAssessment(targetUrl: string, approvedScope: string[]) {
  const policy: NetworkPolicy = { allowedHostPatterns: approvedScope, allowPrivateNetworks: false };
  const seed = await safeFetch(targetUrl, policy, {
    method: 'GET',
    timeoutMs: 8_000,
    maxBytes: 512 * 1024,
    maxRedirects: 3,
    headers: { accept: 'text/html,*/*;q=0.5' },
  });
  const seedUrl = new URL(seed.url);
  const candidates = new Map<string, URL>();
  if (seedUrl.searchParams.size) candidates.set(seedUrl.toString(), seedUrl);

  const html = seed.body.toString('utf8');
  for (const match of html.matchAll(/(?:href|action)\s*=\s*["']([^"'#]+)["']/gi)) {
    if (candidates.size >= MAX_CANDIDATES * 2) break;
    try {
      const url = new URL(match[1]!, seedUrl);
      if (url.origin === seedUrl.origin && url.searchParams.size > 0) candidates.set(url.toString(), url);
    } catch { /* Ignore malformed links. */ }
  }

  const findings: ReflectionFinding[] = [];
  const tested: Array<Record<string, string | number>> = [];
  let requestsSent = 1;
  let testedParameters = 0;

  for (const candidate of [...candidates.values()].slice(0, MAX_CANDIDATES)) {
    for (const [parameter] of candidate.searchParams.entries()) {
      if (testedParameters >= MAX_PARAMETERS) break;
      if (SENSITIVE_PARAM.test(parameter) || SIDE_EFFECT_PARAM.test(parameter)) continue;
      testedParameters += 1;
      const marker = `ppxss_${randomUUID().replaceAll('-', '')}`;
      const inertPayload = `${marker}"'><ppxssprobe data-ppxss="${marker}">${marker}</ppxssprobe>`;
      const safeUrl = redactUrl(candidate);

      try {
        const response = await safeFetch(probeUrl(candidate, parameter, inertPayload).toString(), policy, {
          method: 'GET',
          timeoutMs: 5_000,
          maxBytes: MAX_BODY_BYTES,
          maxRedirects: 2,
          headers: { accept: 'text/html,*/*;q=0.5' },
        });
        requestsSent += 1;
        const contentType = response.headers['content-type'] ?? '';
        if (!/text\/html/i.test(contentType)) {
          tested.push({ url: safeUrl, parameter, result: 'Non-HTML response; reflection context not evaluated', status: response.status });
          continue;
        }
        const body = response.body.toString('utf8');
        const reflected = body.includes(marker);
        const rawCustomElement = body.includes(`<ppxssprobe data-ppxss="${marker}">`);
        const encodedTag = body.toLowerCase().includes(`&lt;ppxssprobe data-ppxss="${marker.toLowerCase()}"&gt;`);

        if (rawCustomElement) {
          findings.push({
            code: 'XSS_RAW_HTML_REFLECTION',
            title: 'Potential unsafe raw HTML reflection',
            severity: 'MEDIUM',
            confidence: 'HIGH',
            description: 'The exact inert custom-element markup string was returned unescaped in the HTML response. This is evidence of raw HTML reflection, but it may occur in a non-rendering context; no script was executed and this is not proof of executable XSS.',
            recommendation: 'Apply context-aware output encoding. Render untrusted values as text, avoid HTML string concatenation, and use a maintained HTML sanitizer only where HTML input is a required feature. Confirm the exact sink with an authorized code review or isolated staging test.',
            evidence: { url: safeUrl, parameter, status: response.status, markerReflected: true, rawMarkupStringObserved: true },
          });
        } else if (reflected && !encodedTag) {
          tested.push({ url: safeUrl, parameter, result: 'Marker reflected; no raw custom element observed', status: response.status });
        } else {
          tested.push({ url: safeUrl, parameter, result: encodedTag ? 'HTML-encoded reflection observed' : 'No marker reflection observed', status: response.status });
        }
      } catch {
        tested.push({ url: safeUrl, parameter, error: 'Probe blocked, timed out, or endpoint unavailable' });
      }
    }
  }

  return {
    module: 'xss_reflection_safe',
    summary: testedParameters
      ? 'Inert reflected-input and HTML-context checks completed on eligible public GET parameters'
      : 'No eligible public GET query parameters were discovered',
    scopeNote: 'This check sends bounded GET requests only within the approved host scope. Its payload is an inert custom HTML element: it does not execute JavaScript, submit forms, authenticate, or prove exploitability. Findings require manual validation.',
    testedParameters,
    requestsSent,
    tested,
    findings,
  };
}
