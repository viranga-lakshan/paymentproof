import dns from 'node:dns/promises';
import type { SafeResponse } from '@paymentproof/security-utils';

/**
 * Shared passive-observation modules used by both the public scanner (Mode A,
 * no authorization) and the deep-assessment engine (Mode B, authorized Target)
 * for the read-only checks the two have in common — availability, TLS,
 * security headers, cookie flags, DNS records and script inventory. Nothing
 * here authenticates, submits forms, or otherwise changes target state.
 */

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';

export interface ScanFinding {
  code: string;
  title: string;
  severity: Severity;
  /** Always "observed": this engine only reports what it directly observed. */
  confidence: 'observed';
  description: string;
  recommendation: string;
  evidence?: Record<string, unknown>;
}

export interface ScanModule {
  module: string;
  summary: string;
  findings: ScanFinding[];
  data: Record<string, unknown>;
}

export const SEVERITY_WEIGHT: Record<Severity, number> = { CRITICAL: 40, HIGH: 20, MEDIUM: 8, LOW: 3, INFORMATIONAL: 0 };

/** Heuristic 0 (worst) – 100 (best) summary. Not a CVSS score; see documentation. */
export function scoreOf(modules: ScanModule[]): number {
  const penalty = modules.flatMap((m) => m.findings).reduce((sum, f) => sum + SEVERITY_WEIGHT[f.severity], 0);
  return Math.max(0, 100 - Math.min(100, penalty));
}

// ───────────────────────── availability ─────────────────────────

export function availabilityModule(res: SafeResponse): ScanModule {
  const findings: ScanFinding[] = [];
  if (res.status >= 500) {
    findings.push({
      code: 'SERVER_ERROR',
      title: 'Website returned a server error',
      severity: 'MEDIUM',
      confidence: 'observed',
      description: `The homepage responded with HTTP ${res.status}.`,
      recommendation: 'Investigate the application/server logs for the cause of the error response.',
    });
  }
  if (res.redirects.length > 3) {
    findings.push({
      code: 'LONG_REDIRECT_CHAIN',
      title: 'Long redirect chain',
      severity: 'LOW',
      confidence: 'observed',
      description: `${res.redirects.length} redirects were followed before reaching the final page.`,
      recommendation: 'Reduce the number of redirect hops; each adds latency and a chance for a misconfiguration.',
    });
  }
  return {
    module: 'availability',
    summary: `HTTP ${res.status} in ${res.durationMs} ms, ${res.redirects.length} redirect(s)`,
    findings,
    data: { status: res.status, durationMs: res.durationMs, redirects: res.redirects, truncated: res.truncated },
  };
}

// ───────────────────────── TLS ─────────────────────────

export function tlsModule(url: URL, res: SafeResponse): ScanModule {
  const findings: ScanFinding[] = [];
  if (url.protocol !== 'https:') {
    findings.push({
      code: 'NO_HTTPS',
      title: 'Site does not use HTTPS',
      severity: 'CRITICAL',
      confidence: 'observed',
      description: 'The requested page was served over plain HTTP.',
      recommendation: 'Serve all pages, especially checkout and account pages, exclusively over HTTPS with HSTS enabled.',
    });
    return { module: 'tls', summary: 'No HTTPS', findings, data: {} };
  }
  const tls = res.tls;
  if (!tls) return { module: 'tls', summary: 'TLS information unavailable', findings, data: {} };
  if (!tls.authorized) {
    findings.push({
      code: 'INVALID_CERTIFICATE',
      title: 'TLS certificate is not valid',
      severity: 'CRITICAL',
      confidence: 'observed',
      description: `Certificate validation failed: ${tls.authorizationError ?? 'unknown reason'}.`,
      recommendation: 'Install a certificate issued by a trusted CA for this exact hostname, and keep the chain complete.',
    });
  }
  if (tls.validTo) {
    const daysLeft = Math.floor((new Date(tls.validTo).getTime() - Date.now()) / 86_400_000);
    if (daysLeft < 0) {
      findings.push({
        code: 'CERT_EXPIRED',
        title: 'TLS certificate has expired',
        severity: 'CRITICAL',
        confidence: 'observed',
        description: `The certificate expired on ${tls.validTo}.`,
        recommendation: 'Renew the certificate immediately; browsers will block visitors.',
      });
    } else if (daysLeft < 14) {
      findings.push({
        code: 'CERT_EXPIRING_SOON',
        title: 'TLS certificate expires soon',
        severity: 'MEDIUM',
        confidence: 'observed',
        description: `The certificate expires in ${daysLeft} day(s) (${tls.validTo}).`,
        recommendation: 'Renew the certificate before expiry, ideally via automated renewal.',
      });
    }
  }
  if (tls.protocol && /TLSv1(\.0|\.1)?$/.test(tls.protocol) && tls.protocol !== 'TLSv1.2' && tls.protocol !== 'TLSv1.3') {
    findings.push({
      code: 'OUTDATED_TLS_VERSION',
      title: `Outdated protocol in use (${tls.protocol})`,
      severity: 'HIGH',
      confidence: 'observed',
      description: `The connection negotiated ${tls.protocol}, which is deprecated.`,
      recommendation: 'Disable TLS 1.0/1.1 and require TLS 1.2 or newer.',
    });
  }
  return {
    module: 'tls',
    summary: `${tls.protocol ?? 'unknown protocol'}, certificate ${tls.authorized ? 'valid' : 'invalid'}`,
    findings,
    data: { protocol: tls.protocol, cipher: tls.cipher, subjectCN: tls.subjectCN, issuerCN: tls.issuerCN, validFrom: tls.validFrom, validTo: tls.validTo },
  };
}

// ───────────────────────── security headers ─────────────────────────

export const HEADER_CHECKS: Array<{ header: string; code: string; title: string; severity: Severity; recommendation: string }> = [
  { header: 'strict-transport-security', code: 'MISSING_HSTS', title: 'Missing Strict-Transport-Security header', severity: 'HIGH', recommendation: 'Send HSTS with a long max-age and includeSubDomains once every page is served over HTTPS.' },
  { header: 'content-security-policy', code: 'MISSING_CSP', title: 'Missing Content-Security-Policy header', severity: 'MEDIUM', recommendation: 'Define a CSP restricting script, style and frame sources to reduce the impact of injected content.' },
  { header: 'x-content-type-options', code: 'MISSING_XCTO', title: 'Missing X-Content-Type-Options header', severity: 'LOW', recommendation: 'Send "X-Content-Type-Options: nosniff" to stop MIME-type sniffing.' },
  { header: 'referrer-policy', code: 'MISSING_REFERRER_POLICY', title: 'Missing Referrer-Policy header', severity: 'LOW', recommendation: 'Send a Referrer-Policy such as "strict-origin-when-cross-origin" to limit URL leakage to third parties.' },
  { header: 'permissions-policy', code: 'MISSING_PERMISSIONS_POLICY', title: 'Missing Permissions-Policy header', severity: 'LOW', recommendation: 'Restrict powerful browser features (camera, microphone, payment) that the page does not use.' },
];

export function headersModule(headers: Record<string, string | string[]>): ScanModule {
  const findings: ScanFinding[] = [];
  const lower = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  for (const check of HEADER_CHECKS) {
    if (!lower.has(check.header)) {
      findings.push({ code: check.code, title: check.title, severity: check.severity, confidence: 'observed', description: `The response did not include the "${check.header}" header.`, recommendation: check.recommendation });
    }
  }
  const hsts = String(lower.get('strict-transport-security') ?? '');
  if (hsts) {
    const maxAge = hsts.match(/(?:^|;)\s*max-age\s*=\s*(\d+)/i);
    const seconds = maxAge ? Number(maxAge[1]) : 0;
    if (!maxAge || seconds < 15_552_000) {
      findings.push({
        code: 'WEAK_HSTS_MAX_AGE',
        title: 'HSTS max-age is missing or shorter than six months',
        severity: 'MEDIUM',
        confidence: 'observed',
        description: 'The Strict-Transport-Security header does not advertise a max-age of at least 15,552,000 seconds.',
        recommendation: 'After confirming HTTPS works across the domain, configure HSTS with max-age=31536000. Add includeSubDomains only after verifying every subdomain supports HTTPS.',
        evidence: { maxAgeSeconds: maxAge ? seconds : null },
      });
    }
  }
  const csp = String(lower.get('content-security-policy') ?? '');
  const scriptDirective = csp.split(';').map((part) => part.trim()).find((part) => /^script-src(?:\s|$)/i.test(part))
    ?? csp.split(';').map((part) => part.trim()).find((part) => /^default-src(?:\s|$)/i.test(part))
    ?? '';
  if (csp && !scriptDirective) {
    findings.push({
      code: 'CSP_MISSING_SCRIPT_POLICY',
      title: 'CSP does not define a script-src or default-src directive',
      severity: 'MEDIUM',
      confidence: 'observed',
      description: 'A Content-Security-Policy header exists, but no script-src or default-src directive was observed. The policy therefore does not provide an explicit script source restriction.',
      recommendation: 'Define a restrictive script-src directive using trusted origins, nonces or hashes. Avoid broad wildcard sources and unsafe-inline/unsafe-eval.',
    });
  }
  if (/'unsafe-eval'/i.test(scriptDirective)) {
    findings.push({
      code: 'CSP_UNSAFE_EVAL',
      title: 'Content Security Policy permits unsafe-eval',
      severity: 'MEDIUM',
      confidence: 'observed',
      description: 'The effective script policy includes unsafe-eval, allowing JavaScript evaluation primitives that weaken CSP protection against script injection.',
      recommendation: 'Remove unsafe-eval and refactor dependencies that require eval(), new Function(), or string-based timers. Validate the change in report-only mode first.',
      evidence: { directive: scriptDirective.slice(0, 300) },
    });
  }
  const hasNonceOrHash = /'nonce-[^']+'|'sha(?:256|384|512)-[^']+'/i.test(scriptDirective);
  if (/'unsafe-inline'/i.test(scriptDirective) && !hasNonceOrHash) {
    findings.push({
      code: 'CSP_UNSAFE_INLINE_SCRIPT',
      title: 'Content Security Policy permits inline scripts',
      severity: 'MEDIUM',
      confidence: 'observed',
      description: 'The effective script policy includes unsafe-inline without a nonce or hash source. This reduces CSP protection against injected inline scripts.',
      recommendation: 'Replace inline script allowances with per-response nonces or hashes and remove unsafe-inline after validating the policy.',
      evidence: { directive: scriptDirective.slice(0, 300) },
    });
  }
  const frameProtected = lower.has('x-frame-options') || /frame-ancestors/i.test(csp);
  if (!frameProtected) {
    findings.push({
      code: 'MISSING_FRAME_PROTECTION',
      title: 'No clickjacking protection (X-Frame-Options / frame-ancestors)',
      severity: 'MEDIUM',
      confidence: 'observed',
      description: 'The response has neither X-Frame-Options nor a CSP frame-ancestors directive.',
      recommendation: "Send \"X-Frame-Options: DENY\" or a CSP with frame-ancestors restricting who may embed the page.",
    });
  }
  const corsOrigin = lower.get('access-control-allow-origin');
  const corsCredentials = String(lower.get('access-control-allow-credentials') ?? '').toLowerCase() === 'true';
  if (String(corsOrigin ?? '').trim() === '*' && corsCredentials) {
    findings.push({
      code: 'CORS_WILDCARD_WITH_CREDENTIALS',
      title: 'CORS wildcard is combined with credential allowance',
      severity: 'LOW',
      confidence: 'observed',
      description: 'The response advertises Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true. Browsers reject credentialed wildcard CORS responses, so this is a configuration inconsistency rather than proof of cross-origin data exposure.',
      recommendation: 'If credentialed cross-origin access is required, allow only explicit trusted origins and validate the Origin server-side. Otherwise remove Access-Control-Allow-Credentials.',
      evidence: { allowOrigin: '*', allowCredentials: true },
    });
  }
  return {
    module: 'headers',
    summary: `${findings.length} header issue(s) found`,
    findings,
    data: { present: Object.fromEntries([...lower.entries()].filter(([k]) => HEADER_CHECKS.some((c) => c.header === k) || ['x-frame-options', 'content-security-policy', 'access-control-allow-origin', 'access-control-allow-credentials'].includes(k))) },
  };
}

// ───────────────────────── cookies ─────────────────────────

/**
 * Takes the already-redacted headers (see `redactHeaders`): the Set-Cookie
 * value is replaced with [REDACTED] before this function ever sees it, so
 * the raw cookie value never passes through scanner logic at all — only the
 * cookie name (an identifier, not a secret) and its Secure/HttpOnly/SameSite
 * attribute flags are inspected.
 */
const SESSION_COOKIE_NAME_RE = /(?:^|[_-])(session|sess|auth|token|jwt|sid|csrf|xsrf|phpsessid|jsessionid|connect\.sid|access|refresh|login)(?:$|[_-])/i;
const ANALYTICS_OR_CONSENT_COOKIE_RE = /(?:utm|consent|locale|region|^_ga|^_gid|^_fbp|^_gcl|^_lb_|qclid|cookie[-_]?id)/i;

export function cookiesModule(redactedHeaders: Record<string, string | string[]>, isHttps: boolean): ScanModule {
  const raw = redactedHeaders['set-cookie'];
  const list = raw ? (Array.isArray(raw) ? raw : [raw]) : [];
  const findings: ScanFinding[] = [];
  const nonSessionInsecureNames: string[] = [];
  const nonSessionJsReadableNames: string[] = [];

  const analyzed = list.map((c) => {
    const [pair, ...attrParts] = c.split(';');
    const name = (pair ?? '').split('=')[0]?.trim() ?? '(unnamed)';
    const attrs = attrParts.map((a) => a.trim());
    const flags = { secure: attrs.some((a) => /^secure$/i.test(a)), httpOnly: attrs.some((a) => /^httponly$/i.test(a)), sameSite: attrs.find((a) => /^samesite=/i.test(a))?.split('=')[1] ?? 'None (default)' };
    const isSessionCookie = SESSION_COOKIE_NAME_RE.test(name) && !ANALYTICS_OR_CONSENT_COOKIE_RE.test(name);

    if (isHttps && !flags.secure) {
      if (isSessionCookie) {
        findings.push({ code: 'COOKIE_MISSING_SECURE', title: `Session cookie "${name}" missing the Secure attribute`, severity: 'MEDIUM', confidence: 'observed', description: `Session cookie "${name}" can be sent over an unencrypted connection.`, recommendation: 'Set the Secure attribute on every session/authentication cookie served over HTTPS.' });
      } else {
        nonSessionInsecureNames.push(name);
      }
    }
    if (!flags.httpOnly) {
      if (isSessionCookie) {
        findings.push({ code: 'COOKIE_MISSING_HTTPONLY', title: `Session cookie "${name}" missing HttpOnly`, severity: 'LOW', confidence: 'observed', description: `Session cookie "${name}" is readable by JavaScript, increasing XSS impact if a script-injection flaw exists elsewhere.`, recommendation: 'Set HttpOnly on session/authentication cookies so JavaScript cannot read them.' });
      } else {
        nonSessionJsReadableNames.push(name);
      }
    }
    if (/^none$/i.test(flags.sameSite) && isSessionCookie) {
      findings.push({ code: 'COOKIE_SAMESITE_NONE', title: `Session cookie "${name}" uses SameSite=None`, severity: 'LOW', confidence: 'observed', description: `Session cookie "${name}" is sent on cross-site requests.`, recommendation: 'Use SameSite=Lax or Strict unless cross-site delivery is required; pair None with Secure.' });
    }
    return { name, ...flags };
  });

  if (nonSessionInsecureNames.length > 0) {
    findings.push({
      code: 'COOKIE_NON_SESSION_MISSING_SECURE',
      title: `${nonSessionInsecureNames.length} non-session cookie(s) missing the Secure attribute`,
      severity: 'LOW',
      confidence: 'observed',
      description: `Non-session/analytics/preference cookie(s) (${nonSessionInsecureNames.slice(0, 6).join(', ')}${nonSessionInsecureNames.length > 6 ? ', ...' : ''}) lack the Secure flag over HTTPS.`,
      recommendation: 'Set the Secure attribute on cookies served over HTTPS.',
      evidence: { cookies: nonSessionInsecureNames.slice(0, 15) },
    });
  }
  if (nonSessionJsReadableNames.length > 0) {
    findings.push({
      code: 'COOKIE_NON_SESSION_MISSING_HTTPONLY',
      title: `${nonSessionJsReadableNames.length} analytics/consent/preference cookie(s) readable by JavaScript (no HttpOnly)`,
      severity: 'INFORMATIONAL',
      confidence: 'observed',
      description: `Non-session cookie(s) (${nonSessionJsReadableNames.slice(0, 6).join(', ')}${nonSessionJsReadableNames.length > 6 ? ', ...' : ''}) omit HttpOnly. Analytics, consent, and locale cookies often require JavaScript access intentionally.`,
      recommendation: 'Verify none of these cookies carry sensitive session or authentication state.',
      evidence: { cookies: nonSessionJsReadableNames.slice(0, 15) },
    });
  }

  return { module: 'cookies', summary: list.length ? `${list.length} cookie(s) observed` : 'No cookies set on the homepage response', findings, data: { cookies: analyzed } };
}

// ───────────────────────── DNS ─────────────────────────

export async function dnsModule(host: string): Promise<ScanModule> {
  const findings: ScanFinding[] = [];
  const data: Record<string, unknown> = {};
  const lookups: Array<[string, () => Promise<unknown>]> = [
    ['a', () => dns.resolve4(host)],
    ['aaaa', () => dns.resolve6(host)],
    ['mx', () => dns.resolveMx(host)],
    ['ns', () => dns.resolveNs(host)],
    ['txt', () => dns.resolveTxt(host)],
    // DMARC is published at _dmarc.<domain>, not at the apex TXT name.
    ['dmarc', () => dns.resolveTxt(`_dmarc.${host}`)],
  ];
  for (const [key, fn] of lookups) {
    try {
      data[key] = await fn();
    } catch {
      data[key] = [];
    }
  }
  // DKIM keys are published at <selector>._domainkey.<domain>, and the
  // selector is chosen by the sender with no central registry, so we can only
  // probe a small bounded set of the selectors common mail providers use. A
  // hit proves DKIM is configured; a miss across all of them is only weak
  // evidence of absence (a custom selector would be missed), so the "no DKIM"
  // finding is reported at low severity, consistent with NO_SPF/NO_DMARC.
  const DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'dkim', 'mail', 's1', 's2'];
  const dkimSelectorsFound: string[] = [];
  for (const selector of DKIM_SELECTORS) {
    try {
      const records = await dns.resolveTxt(`${selector}._domainkey.${host}`);
      const joined = records.map((r) => r.join('').trim());
      if (joined.some((r) => /\bv=DKIM1\b/i.test(r) || /\bp=[A-Za-z0-9+/]/.test(r))) {
        dkimSelectorsFound.push(selector);
      }
    } catch {
      // Selector not published; continue probing the rest of the bounded list.
    }
  }
  data.dkimSelectors = dkimSelectorsFound;
  const txt = (data.txt as string[][]) ?? [];
  const dmarc = (data.dmarc as string[][]) ?? [];
  const spfRecords = txt.map((r) => r.join('').trim()).filter((r) => /^v=spf1\b/i.test(r));
  const dmarcRecords = dmarc.map((r) => r.join('').trim()).filter((r) => /^v=dmarc1\b/i.test(r));
  const hasSpf = spfRecords.length > 0;
  const hasDmarc = dmarcRecords.length > 0;
  const hasDkim = dkimSelectorsFound.length > 0;
  if (spfRecords.length > 1) {
    findings.push({
      code: 'MULTIPLE_SPF_RECORDS',
      title: 'Multiple SPF records were published',
      severity: 'MEDIUM',
      confidence: 'observed',
      description: 'More than one SPF policy was found in the domain TXT records. Multiple SPF records can cause SPF PermError and undermine sender validation.',
      recommendation: 'Merge authorized sending services into one SPF record and remove duplicate SPF TXT records.',
      evidence: { recordCount: spfRecords.length },
    });
  }
  if (spfRecords.some((r) => /\+all(?:\s|$)/i.test(r))) {
    findings.push({
      code: 'SPF_PERMISSIVE_ALL',
      title: 'SPF policy ends with +all',
      severity: 'HIGH',
      confidence: 'observed',
      description: 'At least one published SPF record uses +all, which authorizes any sender rather than restricting sending hosts.',
      recommendation: 'Replace +all with an appropriate restrictive qualifier such as ~all during rollout or -all once all legitimate senders are included.',
    });
  }
  if (hasDmarc && dmarcRecords.some((r) => /(?:^|;)\s*p\s*=\s*none(?:;|$)/i.test(r))) {
    findings.push({
      code: 'DMARC_MONITOR_ONLY',
      title: 'DMARC policy is monitoring-only',
      severity: 'LOW',
      confidence: 'observed',
      description: 'The published DMARC policy uses p=none and therefore requests reporting without asking receivers to quarantine or reject failing messages.',
      recommendation: 'Review aggregate reports, align legitimate sending services, then consider moving to p=quarantine or p=reject with a staged rollout.',
      evidence: { policy: 'none' },
    });
  }
  if (!hasSpf) {
    findings.push({ code: 'NO_SPF', title: 'No SPF record found', severity: 'LOW', confidence: 'observed', description: 'No SPF TXT record was found for this domain.', recommendation: 'Publish an SPF record to reduce email spoofing of this domain.' });
  }
  if (!hasDmarc) {
    findings.push({ code: 'NO_DMARC', title: 'No DMARC record found', severity: 'LOW', confidence: 'observed', description: 'No DMARC record (_dmarc TXT) was found for this domain.', recommendation: 'Publish a DMARC policy to control handling of unauthenticated email claiming this domain.' });
  }
  if (!hasDkim) {
    findings.push({ code: 'NO_DKIM', title: 'No DKIM record found at common selectors', severity: 'LOW', confidence: 'observed', description: `No DKIM key (v=DKIM1 TXT at <selector>._domainkey.${host}) was found at any of the common selectors probed (${DKIM_SELECTORS.join(', ')}). DKIM signing lets receivers cryptographically verify a message genuinely came from this domain; without it, SPF and DMARC alignment are weaker. A custom selector would not be detected by this bounded probe.`, recommendation: 'Publish a DKIM key and sign outbound mail. If DKIM is already configured under a custom selector, no action is needed.', evidence: { selectorsProbed: DKIM_SELECTORS.length } });
  }
  return { module: 'dns', summary: `${(data.a as string[] | undefined)?.length ?? 0} A, ${(data.ns as string[] | undefined)?.length ?? 0} NS record(s)`, findings, data };
}

// ───────────────────────── script inventory ─────────────────────────

const SRC_RE = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi;
const VERSION_RE = /[-._](\d+\.\d+(?:\.\d+)?)/;
// Conservative "known old major version" floors for a few widely-used libraries, matched by filename.
const OUTDATED_FLOORS: Array<{ name: RegExp; minMajor: number }> = [
  { name: /jquery(?!-ui)/i, minMajor: 3 },
  { name: /jquery-ui/i, minMajor: 1 },
  { name: /bootstrap/i, minMajor: 4 },
  { name: /angular(?!js)/i, minMajor: 12 },
  { name: /lodash/i, minMajor: 4 },
];

export function extractScripts(html: string, pageUrl: URL): Map<string, { origin: 'same-origin' | 'third-party'; version?: string }> {
  const scripts = new Map<string, { origin: 'same-origin' | 'third-party'; version?: string }>();
  for (const match of html.matchAll(SRC_RE)) {
    const src = match[1]!;
    if (src.startsWith('data:')) continue;
    let resolved: URL;
    try {
      resolved = new URL(src, pageUrl);
    } catch {
      continue;
    }
    const key = resolved.toString();
    if (scripts.has(key)) continue;
    const origin: 'same-origin' | 'third-party' = resolved.hostname === pageUrl.hostname ? 'same-origin' : 'third-party';
    const versionMatch = resolved.pathname.match(VERSION_RE) ?? resolved.search.match(VERSION_RE);
    scripts.set(key, { origin, version: versionMatch?.[1] });
  }
  return scripts;
}

export function scriptsModule(html: string, pageUrl: URL): ScanModule {
  const findings: ScanFinding[] = [];
  const scripts = extractScripts(html, pageUrl);
  for (const [url, info] of scripts) {
    if (!info.version) continue;
    const floor = OUTDATED_FLOORS.find((f) => f.name.test(url));
    if (!floor) continue;
    const major = Number(info.version.split('.')[0]);
    if (Number.isFinite(major) && major < floor.minMajor) {
      findings.push({
        code: 'OUTDATED_JS_LIBRARY',
        title: `Possibly outdated script library (${info.version})`,
        severity: 'MEDIUM',
        confidence: 'observed',
        description: `A script URL suggests version ${info.version}, below the ${floor.minMajor}.x generation.`,
        recommendation: 'Confirm the library version and update it; older major versions often carry known, publicly disclosed vulnerabilities.',
        evidence: { url },
      });
    }
  }
  const thirdPartyCount = [...scripts.values()].filter((s) => s.origin === 'third-party').length;
  return {
    module: 'scripts',
    summary: `${scripts.size} script(s) found, ${thirdPartyCount} third-party`,
    findings,
    data: { scripts: [...scripts.entries()].map(([url, info]) => ({ url, ...info })) },
  };
}
