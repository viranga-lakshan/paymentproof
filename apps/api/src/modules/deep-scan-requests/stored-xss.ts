import { randomBytes } from 'node:crypto';
import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { isLabHostAllowed } from '../../lib/network';
import { assertSafeProductionRequest, buildAuthHeadersForIdentity, redactSensitiveText } from './production-safety-guard';
import { redactedPath, resolveApprovedApiUrl } from './api-authz-live';
import type { ApiAuthzStoredConfig } from './website-config';

export type StoredXssFinding = {
  code: string;
  title: string;
  severity: 'HIGH' | 'MEDIUM' | 'INFORMATIONAL';
  confidence: 'HIGH' | 'MEDIUM';
  classification: 'CONFIRMED' | 'POTENTIAL' | 'INFORMATIONAL';
  endpoint?: string;
  method?: string;
  description: string;
  recommendation: string;
  evidence: Record<string, unknown>;
};

/**
 * Stored (persistent) XSS verification via a store-then-view flow. Unlike
 * reflected-XSS (xss-reflection.ts), this submits a benign, non-executing
 * canary to an admin-configured write surface (e.g. a profile/comment/search
 * field) and then, on a SEPARATE later GET to the configured view surface,
 * checks whether the canary's raw HTML delimiters survived UNescaped — the
 * signature of a persisted-then-rendered injection point.
 *
 * The canary is inert: it contains no <script>, event handler, or executable
 * payload — only a unique token wrapped in harmless `<ppx>` delimiters plus a
 * quote/equals, which an output encoder would escape. Detecting the exact raw
 * (unescaped) substring on the later view proves the value is reflected into
 * an HTML context without encoding; it never executes anything.
 *
 * SAFE_ACTIVE tier: it writes one benign value, so (like file-upload-probe)
 * it runs under a plain module tag with no activeTamperingAuthorized flag,
 * but every write goes through ProductionSafetyGuard's `stored_xss_probe`
 * purpose, which hard-blocks checkout/payment/order/account-deletion paths.
 * It never guesses a surface: both paths and the field name must be
 * admin-configured, else it reports NOT_TESTED.
 */
export async function runStoredXssAssessment(input: {
  baseUrl: string;
  approvedScope: string[];
  submitPath?: string;
  viewPath?: string;
  fieldName?: string;
  authConfig?: ApiAuthzStoredConfig | null;
}): Promise<{
  module: string;
  summary: string;
  scopeNote: string;
  testedParameters: number;
  requestsSent: number;
  tested: Array<Record<string, unknown>>;
  findings: StoredXssFinding[];
}> {
  if (!input.submitPath || !input.viewPath || !input.fieldName) {
    return {
      module: 'stored_xss_safe',
      summary: 'Stored XSS test NOT_TESTED: a submit path, a view path, and a field name must all be configured.',
      scopeNote: 'This assessment never guesses a write surface; configure the store and view endpoints plus the field name to enable it.',
      testedParameters: 0,
      requestsSent: 0,
      tested: [],
      findings: [
        {
          code: 'STORED_XSS_NOT_CONFIGURED',
          title: 'Stored XSS test was not run',
          severity: 'INFORMATIONAL',
          confidence: 'HIGH',
          classification: 'INFORMATIONAL',
          description: 'No submit path, view path, and/or field name was configured. This check never guesses a state-accepting surface.',
          recommendation: 'Configure a safe write surface (e.g. a profile/comment/search field), the page that later renders it, and the field name to enable persistent-XSS testing.',
          evidence: {},
        },
      ],
    };
  }

  const findings: StoredXssFinding[] = [];
  const tested: Array<Record<string, unknown>> = [];
  let requestsSent = 0;

  const base = new URL(input.baseUrl);
  const policy: NetworkPolicy = { allowedHostPatterns: input.approvedScope, allowPrivateNetworks: isLabHostAllowed(base.hostname) };
  const headers = input.authConfig ? buildAuthHeadersForIdentity(input.authConfig, 'A') : {};
  const submitUrl = resolveApprovedApiUrl(base, input.submitPath, input.approvedScope);
  const viewUrl = resolveApprovedApiUrl(base, input.viewPath, input.approvedScope);

  // Inert canary: unique token + harmless (non-executing) HTML delimiters a
  // correct output encoder would escape. No <script>, no event handler.
  const token = `ppsx${randomBytes(6).toString('hex')}`;
  const rawCanary = `${token}<ppx>"'`;

  try {
    assertSafeProductionRequest(submitUrl.pathname + submitUrl.search, 'POST', { purpose: 'stored_xss_probe' });
    const submitRes = await safeFetch(submitUrl.toString(), policy, {
      method: 'POST',
      timeoutMs: 8_000,
      maxBytes: 32 * 1024,
      maxRedirects: 0,
      followRedirects: false,
      headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'text/html,*/*', ...headers },
      body: new URLSearchParams({ [input.fieldName]: rawCanary }).toString(),
    });
    requestsSent += 1;
    tested.push({ check: 'submit', path: redactedPath(input.submitPath), status: submitRes.status });

    // Independent later GET to the viewing surface.
    const viewRes = await safeFetch(viewUrl.toString(), policy, {
      method: 'GET',
      timeoutMs: 8_000,
      maxBytes: 512 * 1024,
      maxRedirects: 3,
      headers: { accept: 'text/html,*/*', ...headers },
    });
    requestsSent += 1;
    const body = viewRes.body.toString('utf8');
    const rawReflected = body.includes(rawCanary);
    const tokenPresent = body.includes(token);
    const escapedReflected = tokenPresent && (body.includes(`${token}&lt;ppx&gt;`) || body.includes('&lt;ppx&gt;'));
    tested.push({ check: 'view', path: redactedPath(input.viewPath), status: viewRes.status, rawReflected, tokenPresent });

    if (rawReflected) {
      findings.push({
        code: 'STORED_XSS_PERSISTED_REFLECTION',
        title: 'Persisted input is reflected unescaped into HTML on a later request',
        severity: 'HIGH',
        confidence: 'HIGH',
        classification: 'CONFIRMED',
        endpoint: redactedPath(input.viewPath),
        method: 'GET',
        description: `A benign canary submitted to ${redactedPath(input.submitPath)} was later returned by an independent GET to ${redactedPath(input.viewPath)} with its raw HTML delimiters (\`<\`, \`>\`, \`"\`) intact and unescaped. This confirms a stored value is rendered into an HTML context without output encoding — a persistent XSS sink. The canary itself is inert and executes nothing.`,
        recommendation: 'Context-encode all stored user input on output (HTML-entity-encode <, >, ", \', &), and apply a strict Content-Security-Policy. Encoding on output is the authoritative fix; input filtering alone is insufficient.',
        evidence: { submitPath: redactedPath(input.submitPath), viewPath: redactedPath(input.viewPath), marker: token },
      });
    } else if (escapedReflected) {
      tested.push({ check: 'result', outcome: 'persisted_but_escaped' });
    } else if (tokenPresent) {
      findings.push({
        code: 'STORED_XSS_PERSISTED_UNCONFIRMED',
        title: 'Canary token persisted but unescaped reflection could not be confirmed',
        severity: 'MEDIUM',
        confidence: 'MEDIUM',
        classification: 'POTENTIAL',
        endpoint: redactedPath(input.viewPath),
        method: 'GET',
        description: `The canary token was present on ${redactedPath(input.viewPath)} after submission, but its raw HTML delimiters were not observed verbatim, so unescaped rendering could not be confirmed (the surface may encode partially, or render the value in a non-HTML context).`,
        recommendation: 'Manually verify how this stored value is rendered across all surfaces; confirm output encoding is applied in every HTML context where it appears.',
        evidence: { submitPath: redactedPath(input.submitPath), viewPath: redactedPath(input.viewPath), marker: token },
      });
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message.slice(0, 200) : 'request failed';
    tested.push({ check: 'stored_xss', error: redactSensitiveText(msg) });
    throw err;
  }

  return {
    module: 'stored_xss_safe',
    summary: findings.some((f) => f.classification === 'CONFIRMED')
      ? 'Stored XSS confirmed: persisted input is rendered unescaped on a later request.'
      : findings.length > 0
        ? 'Stored XSS test flagged a potential persisted-input rendering issue for manual review.'
        : 'Stored XSS test completed; no unescaped persisted reflection of the canary was observed.',
    scopeNote: 'A single inert canary (no executable payload) was written to the configured surface and read back on one later GET. Checkout/payment/order/account-deletion paths are hard-blocked for the write.',
    testedParameters: 1,
    requestsSent,
    tested,
    findings,
  };
}
