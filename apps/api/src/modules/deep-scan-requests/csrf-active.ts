import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { isLabHostAllowed } from '../../lib/network';

type CsrfFinding = {
  code: string;
  title: string;
  severity: 'HIGH' | 'MEDIUM' | 'LOW';
  confidence: 'HIGH' | 'MEDIUM';
  description: string;
  recommendation: string;
  evidence: Record<string, string | number | boolean>;
};

type DiscoveredForm = { action: string; method: string; csrfFieldName: string | null; csrfFieldValue: string | null };

const CSRF_FIELD_NAME = /^(?:csrf|_csrf|csrf[_-]?token|xsrf[_-]?token|authenticity_token|__requestverificationtoken|nonce)$/i;
const MAX_FORMS = 3;

function extractPostForms(html: string, baseUrl: URL): DiscoveredForm[] {
  const forms: DiscoveredForm[] = [];
  for (const match of html.matchAll(/<form\b([^>]*)>([\s\S]{0,4000}?)<\/form>/gi)) {
    const attrs = match[1] ?? '';
    const body = match[2] ?? '';
    const method = (attrs.match(/\bmethod\s*=\s*["']([A-Za-z]+)["']/i)?.[1] ?? 'GET').toUpperCase();
    if (method !== 'POST') continue;
    const action = attrs.match(/\baction\s*=\s*["']([^"']*)["']/i)?.[1] ?? '';
    let resolved: URL;
    try {
      resolved = new URL(action || '.', baseUrl);
    } catch {
      continue;
    }
    if (resolved.origin !== baseUrl.origin) continue;
    let csrfFieldName: string | null = null;
    let csrfFieldValue: string | null = null;
    for (const input of body.matchAll(/<input\b([^>]*)>/gi)) {
      const inputAttrs = input[1] ?? '';
      const name = inputAttrs.match(/\bname\s*=\s*["']([^"']+)["']/i)?.[1];
      if (!name || !CSRF_FIELD_NAME.test(name)) continue;
      csrfFieldName = name;
      csrfFieldValue = inputAttrs.match(/\bvalue\s*=\s*["']([^"']*)["']/i)?.[1] ?? '';
      break;
    }
    forms.push({ action: resolved.pathname, method, csrfFieldName, csrfFieldValue });
    if (forms.length >= MAX_FORMS * 2) break;
  }
  return forms;
}

/**
 * Active (non-destructive) CSRF verification. It never submits any form —
 * submitting a real POST form on a production site risks a genuine side
 * effect (signup, order, message send) that this module cannot tell apart
 * from a harmless one. Instead it fetches the same page twice, as two
 * independent unauthenticated "sessions" (no cookies carried between the two
 * safeFetch calls), and compares the anti-CSRF token field between them.
 *
 * A token that does not change between two independent page loads is not
 * bound to a session/request and cannot actually prevent a forged
 * cross-site request, even though a field with that name is present — this
 * upgrades the existing passive "token field present/absent" heuristic to
 * an actively confirmed finding.
 */
export async function runSafeCsrfAssessment(targetUrl: string, approvedScope: string[]) {
  const policy: NetworkPolicy = { allowedHostPatterns: approvedScope, allowPrivateNetworks: isLabHostAllowed(new URL(targetUrl).hostname) };
  const fetchHtml = async () => {
    const res = await safeFetch(targetUrl, policy, {
      method: 'GET', timeoutMs: 8_000, maxBytes: 512 * 1024, maxRedirects: 3,
      headers: { accept: 'text/html,*/*' },
    });
    return { url: new URL(res.url), html: res.body.toString('utf8') };
  };

  const findings: CsrfFinding[] = [];
  const tested: Array<Record<string, string | number>> = [];
  let requestsSent = 0;
  let testedForms = 0;

  try {
    const first = await fetchHtml();
    requestsSent += 1;
    const second = await fetchHtml();
    requestsSent += 1;

    const formsA = extractPostForms(first.html, first.url).slice(0, MAX_FORMS);
    const formsB = extractPostForms(second.html, second.url);

    for (const formA of formsA) {
      testedForms += 1;
      const formB = formsB.find((f) => f.action === formA.action && f.method === formA.method);
      if (!formA.csrfFieldName) {
        findings.push({
          code: 'CSRF_TOKEN_MISSING_ON_FORM',
          title: 'State-changing form has no anti-CSRF token field',
          severity: 'MEDIUM',
          confidence: 'HIGH',
          description: `The POST form targeting ${formA.action} has no recognizable anti-CSRF token field across two independent page loads. Some frameworks protect state-changing requests with a header or SameSite cookie instead of a form field, so this remains a signal requiring confirmation, not proof of exploitability.`,
          recommendation: 'Protect every state-changing request with a synchronizer token, double-submit cookie, or a strict SameSite session cookie plus Origin/Referer verification.',
          evidence: { action: formA.action, method: formA.method },
        });
        tested.push({ action: formA.action, method: formA.method, result: 'no_csrf_field' });
        continue;
      }
      if (formB?.csrfFieldName === formA.csrfFieldName && formB.csrfFieldValue && formB.csrfFieldValue === formA.csrfFieldValue) {
        findings.push({
          code: 'CSRF_TOKEN_STATIC_ACROSS_SESSIONS',
          title: 'Anti-CSRF token is identical across independent page loads',
          severity: 'HIGH',
          confidence: 'HIGH',
          description: `The "${formA.csrfFieldName}" token on the form targeting ${formA.action} had the exact same value on two independently fetched page loads (no shared session). A token that is not bound to a session or a single request cannot prevent a forged cross-site submission even though the field is present.`,
          recommendation: 'Generate a fresh, cryptographically random anti-CSRF token per session (or per request) on the server, bind it to the session, and reject submissions whose token does not match.',
          evidence: { action: formA.action, method: formA.method, field: formA.csrfFieldName },
        });
        tested.push({ action: formA.action, method: formA.method, result: 'static_token' });
      } else {
        tested.push({ action: formA.action, method: formA.method, result: 'token_varies_or_form_changed', field: formA.csrfFieldName });
      }
    }
  } catch {
    tested.push({ result: 'blocked_or_timeout' });
  }

  return {
    module: 'csrf_active_safe',
    summary: testedForms
      ? `Active CSRF token-binding verification completed on ${testedForms} discovered POST form(s)`
      : 'No same-origin POST forms were discovered to verify',
    scopeNote: 'This check never submits any form. It only compares the anti-CSRF token field between two independent, unauthenticated page loads to confirm whether the token is actually session/request-bound.',
    testedParameters: testedForms,
    requestsSent,
    tested,
    findings,
  };
}
