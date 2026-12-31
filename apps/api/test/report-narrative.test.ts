import { describe, expect, it } from 'vitest';
import { enrichFinding, buildReportSummary } from '../src/modules/deep-scan-requests/report-model';
import { generateExecutiveNarrative } from '../src/modules/deep-scan-requests/report-narrative';

describe('executive narrative (optional SLM, deterministic fallback)', () => {
  const findings = [
    { code: 'SQLI_ERROR_DISCLOSURE', severity: 'CRITICAL', confidence: 'HIGH', classification: 'CONFIRMED', title: 'SQLi' },
    { code: 'MISSING_HSTS', severity: 'LOW', confidence: 'MEDIUM', classification: 'POTENTIAL', title: 'No HSTS' },
  ].map(enrichFinding);
  const summary = buildReportSummary(findings, { host: 'shop.example.com', environment: 'PRODUCTION' });

  it('returns the deterministic summary when no SLM endpoint is configured', async () => {
    const narrative = await generateExecutiveNarrative({ host: 'shop.example.com', summary, findings });
    expect(narrative).toBe(summary.executiveSummary);
  });

  it('falls back to deterministic summary when the SLM endpoint is unreachable', async () => {
    const narrative = await generateExecutiveNarrative({
      host: 'shop.example.com',
      summary,
      findings,
      // An address that will fail fast / refuse the connection.
      slmBaseUrl: 'http://127.0.0.1:1',
      slmModel: 'test-model',
    });
    expect(narrative).toBe(summary.executiveSummary);
  });
});
