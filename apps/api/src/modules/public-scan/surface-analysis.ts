import type { ScanFinding, ScanModule } from '../../lib/scan-modules';

const SECRET_PATTERNS: Array<{ name: string; pattern: RegExp }> = [
  { name: 'database connection string', pattern: /(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?):\/\/[^\s"'<>]{8,}/i },
  { name: 'private key material', pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/i },
  { name: 'cloud access key identifier', pattern: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: 'generic credential assignment', pattern: /(?:password|passwd|client_secret|api_secret)\s*[:=]\s*["'][^"'\s]{8,}["']/i },
];
const DB_ERROR = /(?:SQLSTATE\[|ORA-\d{4,5}|SQL syntax.*MySQL|PostgreSQL.*ERROR|SQLite.*(?:Exception|error)|Microsoft SQL Server.*error)/i;
const API_PATH = /(?:https?:\/\/[^\s"'<>]+|(?:\/api|\/graphql|\/rest|\/v[0-9]+)\/[A-Za-z0-9_./?=&:-]*)/gi;
const URL_INPUT = /(?:^|[_-])(url|uri|redirect|return|callback|next|dest|destination|image|file|proxy|webhook)(?:$|[_-])/i;

/**
 * Read-only analysis of content already delivered to a normal browser.
 * This module never submits forms, calls discovered API routes, executes
 * JavaScript, follows user-controlled URLs, or stores matched secret values.
 * Results are indicators for manual review, not proof of exploitable flaws.
 */
export function surfaceAnalysisModule(html: string, pageUrl: URL): ScanModule {
  const findings: ScanFinding[] = [];
  const apiRefs = new Set<string>();
  for (const match of html.matchAll(API_PATH)) {
    const candidate = match[0]!;
    try {
      const resolved = new URL(candidate, pageUrl);
      if (resolved.protocol === 'https:' || resolved.protocol === 'http:') {
        resolved.hash = '';
        apiRefs.add(resolved.origin === pageUrl.origin ? resolved.pathname : resolved.origin + resolved.pathname);
      }
    } catch { /* Ignore malformed public strings. */ }
    if (apiRefs.size >= 100) break;
  }

  const secretMatches = SECRET_PATTERNS.filter(({ pattern }) => pattern.test(html)).map(({ name }) => name);
  if (secretMatches.length) {
    findings.push({
      code: 'PUBLIC_SECRET_OR_DATABASE_INDICATOR',
      title: 'Potential secret or database connection material in public content',
      severity: 'HIGH',
      confidence: 'observed',
      description: \`Publicly delivered page content matched ${secretMatches.length} sensitive-material pattern(s): ${secretMatches.join(', ')}. Values are intentionally not retained. This may be sample text or a false positive and needs owner-side verification.\`,
      recommendation: 'Treat any genuine credential as compromised: revoke and rotate it, remove it from frontend assets and source history, move secrets to server-side secret storage, and review access logs. Never place database connection strings or private keys in browser-delivered code.',
      evidence: { categories: secretMatches },
    });
  }

  if (DB_ERROR.test(html)) {
    findings.push({
      code: 'DATABASE_ERROR_SIGNATURE_IN_PUBLIC_RESPONSE',
      title: 'Database error signature visible in public response',
      severity: 'MEDIUM',
      confidence: 'observed',
      description: 'The public response contains a database-specific error signature. The scanner records only the presence of the signature, not the response text or database data.',
      recommendation: 'Return generic client-facing errors and keep detailed exceptions in access-controlled server logs. Review the relevant application path for unsafe query construction.',
    });
  }

  const inlineHandlers = (html.match(/\son[a-z]+\s*=\s*["']/gi) ?? []).length;
  const dangerousSinks = ['innerHTML', 'outerHTML', 'document.write(', 'insertAdjacentHTML(']
    .filter((sink) => html.includes(sink));
  if (inlineHandlers > 0 || dangerousSinks.length > 0) {
    findings.push({
      code: 'CLIENT_SIDE_SCRIPT_SINK_INDICATOR',
      title: 'Client-side script injection sink indicators found',
      severity: 'LOW',
      confidence: 'observed',
      description: \`Public HTML contains ${inlineHandlers} inline event handler(s) and ${dangerousSinks.length} potentially dangerous DOM sink indicator(s). This is not proof of XSS: exploitability depends on whether untrusted input reaches these sinks without safe encoding.\`,
      recommendation: 'Prefer textContent and safe DOM APIs, remove inline event handlers, apply context-aware output encoding, and use a strict nonce/hash-based Content Security Policy. Confirm source-to-sink flows during an authorized code review.',
      evidence: { inlineEventHandlerCount: inlineHandlers, sinkNames: dangerousSinks },
    });
  }

  const urlLikeParameters = [...html.matchAll(/[?&]([A-Za-z0-9_-]{1,50})=/g)]
    .map((m) => m[1]!)
    .filter((name) => URL_INPUT.test(name));
  const uniqueUrlParams = [...new Set(urlLikeParameters)].slice(0, 30);
  if (uniqueUrlParams.length) {
    findings.push({
      code: 'URL_FETCH_OR_REDIRECT_PARAMETER_SURFACE',
      title: 'URL-fetch or redirect-style parameters discovered',
      severity: 'INFORMATIONAL',
      confidence: 'observed',
      description: \`Public content references ${uniqueUrlParams.length} URL-like parameter name(s). These can be legitimate; the scanner does not send SSRF payloads or request internal addresses.\`,
      recommendation: 'For endpoints that fetch remote resources, enforce strict destination allow-lists, resolve and validate every redirect, block private/link-local/loopback ranges, and avoid accepting arbitrary redirect destinations.',
      evidence: { parameterNames: uniqueUrlParams },
    });
  }

  return {
    module: 'public_surface_analysis',
    summary: \`${apiRefs.size} API-like route(s), ${findings.length} review indicator(s)\`,
    findings,
    data: {
      scopeNote: 'Read-only browser-visible content analysis only. No API endpoints were actively probed; no JavaScript was executed; no secrets or database values are retained.',
      discoveredApiRoutes: [...apiRefs],
      indicators: { inlineEventHandlerCount: inlineHandlers, domSinkNames: dangerousSinks, urlParameterNames: uniqueUrlParams, sensitiveMaterialCategories: secretMatches },
    },
  };
}
