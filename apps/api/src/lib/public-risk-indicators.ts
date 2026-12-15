import type { ScanModule, ScanFinding } from './scan-modules';

/**
 * Read-only indicators extracted from HTML already returned to a normal
 * browser. These are triage signals, not proof that server-side controls fail.
 * No forms are submitted and no application state is changed.
 */
export function publicRiskIndicatorsModule(html: string, pageUrl: URL): ScanModule {
  const findings: ScanFinding[] = [];
  const paymentFieldNames = new Set(['amount', 'price', 'total', 'subtotal', 'currency', 'quantity']);
  const identityFieldNames = new Set(['user_id', 'userid', 'account_id', 'order_id', 'customer_id', 'owner_id']);
  const forms: Array<{ action: string; method: string; fields: string[]; paymentFields: string[]; identityFields: string[] }> = [];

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
    forms.push({ action, method, fields, paymentFields, identityFields });

    if (paymentFields.length) {
      findings.push({
        code: 'CLIENT_SUBMITTED_PAYMENT_FIELDS',
        title: 'Payment values are present in a public form',
        severity: 'MEDIUM',
        confidence: 'observed',
        description: `A publicly delivered form contains field(s): ${paymentFields.join(', ')}. This does not prove the server trusts these values, but they should never be authoritative for pricing or payment decisions.`,
        recommendation: 'Calculate prices, totals, currency and discounts on the server from trusted product/order data. Treat every browser-submitted value as untrusted and verify the payment amount with the payment provider before marking an order paid.',
        evidence: { action, method, fields: paymentFields },
      });
    }
    if (identityFields.length) {
      findings.push({
        code: 'CLIENT_SUBMITTED_OBJECT_IDENTIFIERS',
        title: 'Object identifiers are exposed in a public form',
        severity: 'LOW',
        confidence: 'observed',
        description: `A public form includes identifier field(s): ${identityFields.join(', ')}. Their presence is not an IDOR vulnerability by itself; server-side object-level authorization must be verified.`,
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
    data: { forms, note: 'Static, read-only HTML indicators only; no forms or payment endpoints were invoked.' },
  };
}
