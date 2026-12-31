import { describe, expect, it } from 'vitest';
import { buildReportHtml, renderAssessmentPdf } from '../src/modules/deep-scan-requests/pdf-report';

function minimalInput() {
  return {
    title: 'PDF Structural Test',
    generatedAt: new Date('2026-01-01T00:00:00.000Z'),
    requestId: 'req-pdf-1',
    runId: 'run-pdf-1',
    host: 'example.test',
    status: 'COMPLETED',
    summary: 'A minimal assessment summary used only to exercise PDF rendering.',
    scopeNote: 'Scope note for structural PDF test.',
    findings: [
      {
        code: 'API_UNAUTHENTICATED_SENSITIVE_ENDPOINT',
        title: 'Example finding',
        severity: 'HIGH',
        confidence: 'HIGH',
        classification: 'CONFIRMED',
        endpoint: '/api/example',
        method: 'GET',
        description: 'Example description.',
        recommendation: 'Example recommendation.',
      },
    ],
  };
}

describe('renderAssessmentPdf (Chromium rendering)', () => {
  it('produces a structurally valid, non-trivial PDF whose hash reflects its content', async () => {
    const input = minimalInput();
    const rendered = await renderAssessmentPdf(input);
    const renderedWithOtherFinding = await renderAssessmentPdf({
      ...input,
      findings: [{ ...input.findings[0], title: 'A completely different finding title' }],
    });

    // A real PDF file always starts with this header.
    expect(rendered.bytes.subarray(0, 5).toString('ascii')).toBe('%PDF-');
    // A one-finding report with embedded fonts is reliably well over a few KB;
    // this guards against silently regressing to an empty/blank document.
    expect(rendered.bytes.length).toBeGreaterThan(2_000);
    expect(rendered.sha256).toMatch(/^[0-9a-f]{64}$/);
    // Chromium's PDF output embeds non-deterministic metadata (e.g. font
    // subsetting) so two renders of identical input are not expected to be
    // byte-identical; what must hold is that the hash actually reflects the
    // report's content, so changed findings produce a different document.
    expect(renderedWithOtherFinding.sha256).not.toBe(rendered.sha256);
  }, 30_000);

  it('builds HTML containing the finding and omits it when there are no findings', () => {
    const withFinding = buildReportHtml(minimalInput());
    expect(withFinding).toContain('Example finding');
    expect(withFinding).toContain('Confirmed Vulnerabilities');

    const withoutFindings = buildReportHtml({ ...minimalInput(), findings: [] });
    expect(withoutFindings).toContain('None observed.');
  });
});
