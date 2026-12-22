import { describe, expect, it } from 'vitest';
import { buildReportSummary, enrichFinding, knowledgeForCode, sortFindingsForReport } from '../src/modules/deep-scan-requests/report-model';

describe('professional report model', () => {
  it('maps finding codes to professional knowledge (CWE/OWASP/CVSS/attacker narrative)', () => {
    const sqli = knowledgeForCode('SQLI_ERROR_DISCLOSURE');
    expect(sqli.cwe).toContain('CWE-89');
    expect(sqli.cvssVector).toContain('CVSS:3.1');
    expect(sqli.attackerNarrative.toLowerCase()).toContain('database');

    // Exact payment code
    const price = knowledgeForCode('PAYMENT_CLIENT_SUBMITTED_PRICE_FIELD');
    expect(price.cwe).toContain('CWE-602');
    expect(price.attackerNarrative.toLowerCase()).toContain('price');

    // Prefix fallback for an unlisted PP code
    const pp = knowledgeForCode('PP-007');
    expect(pp.owasp).toContain('API6');

    // Generic fallback for a totally unknown code still returns usable text
    const unknown = knowledgeForCode('SOMETHING_NEW_123');
    expect(unknown.attackerNarrative.length).toBeGreaterThan(0);
    expect(unknown.developerRemediation.length).toBeGreaterThan(0);
  });

  it('enriches a raw finding with narrative, reproduction steps, and remediation', () => {
    const enriched = enrichFinding({
      code: 'API_CROSS_TENANT_OBJECT_ACCESS',
      title: 'Cross-tenant object access',
      severity: 'HIGH',
      confidence: 'HIGH',
      classification: 'CONFIRMED',
      endpoint: '/api/orders/42',
      method: 'GET',
      description: 'Account A read Account B order.',
      recommendation: 'Enforce object-level authorization.',
      evidenceRecord: { reproductionSteps: 'Authenticate as Account A. Request /api/orders/42 belonging to Account B. Observe 200 with B data.', sha256: 'a'.repeat(64) },
    });
    expect(enriched.cwe).toContain('CWE-639');
    expect(enriched.owasp).toContain('API1');
    expect(enriched.attackerNarrative.toLowerCase()).toContain('tenant');
    expect(enriched.reproductionSteps.length).toBeGreaterThanOrEqual(2);
    expect(enriched.developerRemediation).toContain('object-level');
  });

  it('computes risk rating, posture score, and executive summary from the finding mix', () => {
    const findings = [
      { code: 'SQLI_ERROR_DISCLOSURE', severity: 'CRITICAL', confidence: 'HIGH', classification: 'CONFIRMED', title: 'SQLi' },
      { code: 'MISSING_HSTS', severity: 'LOW', confidence: 'MEDIUM', classification: 'POTENTIAL', title: 'No HSTS' },
      { code: 'PAYMENT_ROUTING_DETECTED_PROVIDER_UNCONFIRMED', severity: 'INFORMATIONAL', confidence: 'MEDIUM', classification: 'INFORMATIONAL', title: 'Routing' },
    ].map(enrichFinding);

    const summary = buildReportSummary(findings, { host: 'shop.example.com', environment: 'PRODUCTION' });
    expect(summary.riskRating).toBe('CRITICAL');
    expect(summary.postureScore).toBeLessThan(100);
    expect(summary.counts.confirmed).toBe(1);
    expect(summary.counts.potential).toBe(1);
    expect(summary.counts.informational).toBe(1);
    expect(summary.executiveSummary).toContain('shop.example.com');
    expect(summary.topRisks[0]).toContain('SQLi');
  });

  it('a clean LOW/MEDIUM-only report does not collapse to 0/100 and rates proportionately', () => {
    const findings = [
      { code: 'MISSING_HSTS', severity: 'LOW', confidence: 'MEDIUM', classification: 'POTENTIAL', title: 'No HSTS' },
      { code: 'COOKIE_MISSING_SECURE', severity: 'MEDIUM', confidence: 'MEDIUM', classification: 'POTENTIAL', title: 'Cookie' },
    ].map(enrichFinding);
    const summary = buildReportSummary(findings, { host: 'x.example.com' });
    expect(summary.riskRating).toBe('MEDIUM');
    expect(summary.postureScore).toBeGreaterThan(80);
  });

  it('sorts confirmed findings before potential and by severity', () => {
    const findings = [
      { code: 'A', severity: 'LOW', classification: 'CONFIRMED', title: 'low-confirmed' },
      { code: 'B', severity: 'CRITICAL', classification: 'POTENTIAL', title: 'crit-potential' },
      { code: 'C', severity: 'HIGH', classification: 'CONFIRMED', title: 'high-confirmed' },
    ].map(enrichFinding);
    const sorted = sortFindingsForReport(findings);
    expect(sorted[0]!.title).toBe('high-confirmed');
    expect(sorted[1]!.title).toBe('low-confirmed');
    expect(sorted[2]!.title).toBe('crit-potential');
  });
});
