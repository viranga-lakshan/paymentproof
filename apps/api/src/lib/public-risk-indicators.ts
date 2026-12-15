import type { ScanModule, ScanFinding } from './scan-modules';

/**
 * Read-only indicators extracted from HTML and response headers already
 * delivered to a normal browser. These are triage signals, not proof that
 * server-side controls fail. No forms are submitted and no state is changed.
 */
export function publicRiskIndicatorsModule(
  html: string,
  pageUrl: URL,
  responseHeaders: Record<string, string | string[] | undefined> = {},
): ScanModule {
  const findings: ScanFinding[] = [];
  const paymentFieldNames = new Set(['amount', 'price', 'total', 'subtotal', 'currency', 'quantity']);
  const identityFieldNames = new Set(['user_id', 'userid', 'account_id', 'order_id', 'customer_id', 'owner_id']);
  const forms: Array<{ action: string; method: string; fields: string[]; paymentFields: string[]; identityFields: string[]; category: string }> = [];

  for (const match of html.matchAll(/<form\\b([^>]*)>([\\s\\S]*?)<\\/form>/gi)) {
    const attrs = match[1] ?? '';
    const body = match[2] ?? '';
    const actionRaw = attrs.match(/\\baction\\s*=\\s*["']([^"']*)["']/i)?.[1] ?? '';
    const method = (attrs.match(/\\bmethod\\s*=\\s*["']([^"']*)["']/i)?.[1] ?? 'get').toLowerCase();
    let action = pageUrl.toString();
    try { action = new URL(actionRaw || pageUrl.toString(), pageUrl).toString(); } catch { /* retain page URL */ }

    const fields = [...body.matchAll(/<(?:input|select|textarea)\\b([^>]*)>/gi)].map((field) => {
      const a = field[1] ?? '';
      return (a.match(/\\bname\\s*=\\s*["']([^"']+)["']/i)?.[1] ?? a.match(/\\bid\\s*=\\s*["']([^"']+)["']/i)?.[1] ?? '').toLowerCase();
    }).filter(Boolean);
    const paymentFields = fields.filter((name) => paymentFieldNames.has(name));
    const identityFields = fields.filter((name) => identityFieldNames.has(name));
    const category = /login|signin|sign-in|authenticate/i.test(action + ' ' + fields.join(' ')) ? 'authentication'
      : /register|signup|sign-up|create-account/i.test(action + ' ' + fields.join(' ')) ? 'registration'
      : /reset|forgot|password/i.test(action + ' ' + fields.join(' ')) ? 'password_recovery'
      : /checkout|payment|billing|order/i.test(action) ? 'checkout' : 'general';
    forms.push({ action, method, fields, paymentFields, identityFields, category });

    if (category !== 'general') {
      findings.push({
        code: 'PUBLIC_AUTHENTICATION_SURFACE',
        title: `Public ${category.replace('_', ' ')} form discovered`,
        severity: 'INFORMATIONAL',
        confidence: 'observed',
        description: `A publicly delivered ${category.replace('_', ' ')} form was observed. This identifies an attack surface only; no credentials were submitted and access controls were not tested.`,
        recommendation: 'Ensure authentication endpoints use rate limiting, secure session handling, MFA where appropriate, and server-side authorization checks.',
        evidence: { action, method, category, fieldNames: fields },
      });
    }
    if (paymentFields.length) {
      findings.push({
        code: 'CLIENT_SUBMITTED_PAYMENT_FIELDS',
        title: 'Payment values are present in a public form',
        severity: 'MEDIUM',
        confidence: 'observed',
        description: `A publicly delivered form contains field(s): ${paymentFields.join(', ')}. This does not prove the server trusts these values, but they must never be authoritative for pricing or payment decisions.`,
        recommendation: 'Calculate prices, totals, currency and discounts on the server from trusted product/order data. Verify payment amounts with the provider before marking an order paid.',
        evidence: { action, method, fields: paymentFields },
      });
    }
    if (identityFields.length) {
      findings.push({
        code: 'CLIENT_SUBMITTED_OBJECT_IDENTIFIERS',
        title: 'Object identifiers are exposed in a public form',
        severity: 'LOW',
        confidence: 'observed',
        description: `A public form includes identifier field(s): ${identityFields.join(', ')}. Their presence is not an IDOR vulnerability; server-side object-level authorization must be verified.`,
        recommendation: 'Authorize every object access on the server using the authenticated principal. Do not rely on hidden fields or unpredictable identifiers as access control.',
        evidence: { action, method, fields: identityFields },
      });
    }
    if (new URL(action).protocol === 'http:' && pageUrl.protocol === 'https:') {
      findings.push({
        code: 'HTTPS_FORM_DOWNGRADE',
        title: 'HTTPS page submits a form to HTTP',
        severity: 'HIGH',
        confidence: 'observed',
        description: `A form on an HTTPS page targets an unencrypted HTTP endpoint: ${action}.`,
        recommendation: 'Submit forms only to HTTPS endpoints and enforce HTTPS server-side with HSTS.',
        evidence: { action, method },
      });
    }
  }

  const lowerHeaders = new Map(Object.entries(responseHeaders).map(([key, value]) => [key.toLowerCase(), Array.isArray(value) ? value.join(', ') : String(value ?? '')]));
  const allowOrigin = lowerHeaders.get('access-control-allow-origin');
  const allowCredentials = lowerHeaders.get('access-control-allow-credentials');
  if (allowOrigin === '*') {
    findings.push({
      code: 'CORS_WILDCARD_ORIGIN',
      title: 'CORS allows requests from any origin',
      severity: 'LOW',
      confidence: 'observed',
      description: 'The response includes Access-Control-Allow-Origin: *. This is publicly readable cross-origin access; it does not by itself expose authenticated data.',
      recommendation: 'Use an explicit allow-list of trusted origins for APIs that return sensitive or user-specific data.',
      evidence: { allowOrigin, allowCredentials: allowCredentials ?? null },
    });
  }

  const sqlErrorMarkers = [
    /SQLSTATE\\[[0-9A-Z]+\\]/i, /\\b(?:mysql|mysqli)_?(?:query|error)\\b/i,
    /syntax error.*(?:SQL|mysql|postgres|sqlite)/i, /unterminated quoted string/i,
    /Microsoft OLE DB Provider for SQL Server/i, /ORA-\\d{5}/i,
    /org\\.hibernate\\.exception/i, /SequelizeDatabaseError/i,
  ];
  if (sqlErrorMarkers.some((marker) => marker.test(html))) {
    findings.push({
      code: 'DATABASE_ERROR_DISCLOSURE',
      title: 'Database error signature visible in public HTML',
      severity: 'MEDIUM',
      confidence: 'observed',
      description: 'The public HTML contains a recognizable database/framework error signature. This is information disclosure only and does not confirm SQL injection.',
      recommendation: 'Return generic client-facing errors and keep database exception details in protected server logs. Investigate the underlying error.',
    });
  }

  const inlinePriceMarkers = [...html.matchAll(/(?:data-(?:price|amount|total)|(?:price|amount|total)\\s*[:=])\\s*["']?\\d+(?:\\.\\d{1,2})?/gi)].length;
  if (inlinePriceMarkers > 0 && !findings.some((f) => f.code === 'CLIENT_SUBMITTED_PAYMENT_FIELDS')) {
    findings.push({
      code: 'CLIENT_VISIBLE_PRICE_STATE',
      title: 'Price-like values are embedded in public page markup',
      severity: 'INFORMATIONAL',
      confidence: 'observed',
      description: `${inlinePriceMarkers} price/amount-like markup occurrence(s) were observed. Public display values are normal; this check cannot determine whether the backend independently recalculates totals.`,
      recommendation: 'Ensure checkout APIs recalculate all payable amounts from server-side product and promotion records.',
      evidence: { occurrences: inlinePriceMarkers },
    });
  }

  return {
    module: 'public_risk_indicators',
    summary: `${forms.length} public form(s) inspected; ${findings.length} review indicator(s) found`,
    findings,
    data: { forms, cors: { allowOrigin: allowOrigin ?? null, allowCredentials: allowCredentials ?? null }, note: 'Static HTML/header indicators and bounded read-only GET checks only; no forms or payment endpoints were invoked.' },
  };
}
