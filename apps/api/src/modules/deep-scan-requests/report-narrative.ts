import type { EnrichedFinding, ReportSummary } from './report-model';

/**
 * Optional SLM-assisted executive narrative. When an SLM endpoint is configured
 * it rewrites the deterministic facts we already computed into a tighter
 * executive paragraph for the report; it is never allowed to invent findings or
 * severities. On any failure, timeout, or when no SLM is configured, it returns
 * the deterministic executive summary unchanged. Mirrors the constrained,
 * fallback-first pattern in api-endpoint-selector.ts (selectApiAuthzPaths).
 */
export async function generateExecutiveNarrative(input: {
  host: string;
  summary: ReportSummary;
  findings: EnrichedFinding[];
  slmBaseUrl?: string;
  slmModel?: string;
}): Promise<string> {
  const deterministic = input.summary.executiveSummary;
  if (!input.slmBaseUrl) return deterministic;

  const baseUrl = input.slmBaseUrl.replace(/\/+$/, '');
  const model = input.slmModel || 'qwen2.5:1.5b';
  // Hand the SLM only the already-decided facts; it may rephrase, not re-rate.
  const facts = {
    host: input.host,
    riskRating: input.summary.riskRating,
    postureScore: input.summary.postureScore,
    counts: input.summary.counts,
    topRisks: input.summary.topRisks,
  };
  const prompt = [
    'You are a penetration-test report editor. Write a concise 3-4 sentence executive summary',
    'for the security assessment below. Use ONLY the facts given — do not invent findings,',
    'severities, or numbers. Keep it factual and developer-oriented.',
    'Return JSON with a single key "summary" whose value is the paragraph (plain text).',
    `Facts: ${JSON.stringify(facts)}`,
  ].join('\n');

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4_000);
    try {
      const response = await fetch(`${baseUrl}/api/generate`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ model, prompt, stream: false, format: 'json' }),
        signal: controller.signal,
      });
      if (!response.ok) return deterministic;
      const body = (await response.json()) as { response?: string };
      if (!body.response) return deterministic;
      const parsed = JSON.parse(body.response) as { summary?: unknown };
      const text = typeof parsed.summary === 'string' ? parsed.summary.trim() : '';
      // Guard against an empty, overlong, or degenerate SLM response.
      if (text.length < 40 || text.length > 1200) return deterministic;
      // The SLM must not contradict the decided risk rating; if it omits it, prepend the facts line.
      const prefix = `Overall Risk Rating: ${input.summary.riskRating} | Security Posture Score: ${input.summary.postureScore}/100. `;
      return text.includes(input.summary.riskRating) ? text : prefix + text;
    } finally {
      clearTimeout(timer);
    }
  } catch {
    return deterministic;
  }
}
