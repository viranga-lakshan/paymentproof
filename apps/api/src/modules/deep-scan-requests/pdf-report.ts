import { createHash } from 'node:crypto';
import { chromium } from 'playwright';
import { redactSensitiveText } from './production-safety-guard';
import { buildReportSummary, enrichFinding, type EnrichedFinding, type ReportSeverity } from './report-model';

/** Escapes a value for safe inclusion in the HTML report (never raw-interpolated). */
function esc(value: unknown): string {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

const SEVERITY_COLOR: Record<ReportSeverity, { fg: string; bg: string; border: string }> = {
  CRITICAL: { fg: '#7f1d1d', bg: '#fee2e2', border: '#b91c1c' },
  HIGH: { fg: '#7c2d12', bg: '#ffedd5', border: '#c2410c' },
  MEDIUM: { fg: '#713f12', bg: '#fef3c7', border: '#a16207' },
  LOW: { fg: '#1e3a8a', bg: '#dbeafe', border: '#1d4ed8' },
  INFORMATIONAL: { fg: '#1f2937', bg: '#f3f4f6', border: '#4b5563' },
};

const RISK_COLOR: Record<string, { fg: string; bg: string; border: string }> = {
  CRITICAL: SEVERITY_COLOR.CRITICAL,
  HIGH: SEVERITY_COLOR.HIGH,
  MEDIUM: SEVERITY_COLOR.MEDIUM,
  LOW: SEVERITY_COLOR.LOW,
  MINIMAL: { fg: '#14532d', bg: '#dcfce7', border: '#15803d' },
};

function badge(label: string, color: { fg: string; bg: string; border: string }): string {
  return `<span class="badge" style="color:${color.fg};background:${color.bg};border-color:${color.border}">${esc(label)}</span>`;
}

function classificationBadge(classification: string): string {
  const map: Record<string, { fg: string; bg: string; border: string }> = {
    CONFIRMED: { fg: '#7f1d1d', bg: '#fee2e2', border: '#b91c1c' },
    POTENTIAL: { fg: '#713f12', bg: '#fef3c7', border: '#a16207' },
    INFORMATIONAL: { fg: '#1f2937', bg: '#f3f4f6', border: '#4b5563' },
    NOT_TESTED: { fg: '#374151', bg: '#f9fafb', border: '#9ca3af' },
    ERROR: { fg: '#374151', bg: '#f9fafb', border: '#9ca3af' },
  };
  return badge(classification, map[classification] ?? map.NOT_TESTED!);
}

function statusBadge(status: string): string {
  const upper = status.toUpperCase();
  const color =
    upper === 'COMPLETED' ? { fg: '#14532d', bg: '#dcfce7', border: '#15803d' }
    : upper === 'ERROR' || upper === 'FAILED' ? { fg: '#7f1d1d', bg: '#fee2e2', border: '#b91c1c' }
    : upper === 'NOT_TESTED' || upper === 'BLOCKED' ? { fg: '#374151', bg: '#f9fafb', border: '#9ca3af' }
    : { fg: '#1e3a8a', bg: '#dbeafe', border: '#1d4ed8' };
  return badge(status, color);
}

/** Formats a finding's `evidence` object and evidence record into labeled, redacted lines. */
function formatEvidenceEntries(ev: unknown, evRec: Record<string, unknown> | null): Array<{ label: string; value: string }> {
  const out: Array<{ label: string; value: string }> = [];
  if (ev && typeof ev === 'object') {
    for (const [k, v] of Object.entries(ev as Record<string, unknown>)) {
      if (v === undefined || v === null || v === '' || k === 'module') continue;
      if (Array.isArray(v)) {
        if (v.length > 0) out.push({ label: k, value: v.slice(0, 8).map((x) => redactSensitiveText(String(x))).join(', ') });
      } else if (typeof v === 'object') {
        out.push({ label: k, value: redactSensitiveText(JSON.stringify(v)).slice(0, 220) });
      } else {
        out.push({ label: k, value: redactSensitiveText(String(v)).slice(0, 260) });
      }
    }
  }
  if (evRec?.bodyExcerpt) out.push({ label: 'Observed Excerpt', value: redactSensitiveText(String(evRec.bodyExcerpt)).slice(0, 300) });
  if (evRec?.sanitizedRequestBody) out.push({ label: 'Sanitized Request Body', value: redactSensitiveText(String(evRec.sanitizedRequestBody)).slice(0, 300) });
  if (evRec?.sanitizedResponseBody) out.push({ label: 'Sanitized Response Body', value: redactSensitiveText(String(evRec.sanitizedResponseBody)).slice(0, 300) });
  if (evRec?.testEnvironment) out.push({ label: 'Test Environment', value: String(evRec.testEnvironment) });
  if (evRec?.sha256) out.push({ label: 'Evidence SHA-256', value: String(evRec.sha256) });
  return out;
}

function findingCard(finding: Record<string, unknown>, index: number): string {
  const e: EnrichedFinding = enrichFinding(finding);
  const sevColor = SEVERITY_COLOR[e.severity] ?? SEVERITY_COLOR.INFORMATIONAL;
  const evidence = formatEvidenceEntries(e.evidence, e.evidenceRecord ?? null);
  return `
  <section class="finding" style="border-left-color:${sevColor.border}">
    <h3>${index + 1}. ${esc(e.title)}${e.occurrenceCount > 1 ? ` <span class="muted">(grouped × ${e.occurrenceCount})</span>` : ''}</h3>
    <div class="finding-badges">
      ${badge(e.severity, sevColor)}
      ${badge(`Confidence: ${e.confidence}`, { fg: '#374151', bg: '#f9fafb', border: '#9ca3af' })}
      ${classificationBadge(e.classification)}
      ${e.endpoint ? badge(`${e.method ?? 'GET'} ${e.endpoint}`, { fg: '#1e3a8a', bg: '#eff6ff', border: '#1d4ed8' }) : ''}
    </div>
    ${(e.cwe || e.owasp || e.cvssVector) ? `<p class="meta-line">${[e.cwe, e.owasp, e.cvssVector].filter(Boolean).map(esc).join(' &nbsp;|&nbsp; ')}</p>` : ''}
    <p>${esc(e.description)}</p>
    <p><strong>What an attacker can do:</strong> ${esc(e.attackerNarrative)}</p>
    ${e.reproductionSteps.length > 0 ? `
    <div class="repro">
      <strong>Reproduction:</strong>
      <ol>${e.reproductionSteps.map((s) => `<li>${esc(s)}</li>`).join('')}</ol>
    </div>` : ''}
    ${evidence.length > 0 ? `
    <div class="evidence">
      <strong>Evidence</strong>
      ${evidence.map((ent) => `<div class="evidence-row"><span class="evidence-key">${esc(ent.label)}</span><span class="evidence-val">${esc(ent.value)}</span></div>`).join('')}
    </div>` : ''}
    <p class="remediation"><strong>Developer remediation:</strong> ${esc(e.developerRemediation)}</p>
  </section>`;
}

function findingsSection(heading: string, items: Array<Record<string, unknown>>): string {
  if (items.length === 0) {
    return `<h2>${esc(heading)} (0)</h2><p class="muted">None observed.</p>`;
  }
  return `<h2>${esc(heading)} (${items.length})</h2>${items.map((f, i) => findingCard(f, i)).join('')}`;
}

function kvTable(rows: Array<[string, string]>): string {
  return `<table class="kv">${rows.map(([k, v]) => `<tr><th>${esc(k)}</th><td>${v}</td></tr>`).join('')}</table>`;
}

export interface AssessmentReportInput {
  title: string;
  generatedAt: Date;
  requestId: string;
  runId: string;
  host: string;
  status: string;
  summary: string;
  scopeNote: string;
  /** Most intrusive tier the scan was permitted to perform (safety constraint #3). */
  runMode?: 'PASSIVE' | 'SAFE_ACTIVE' | 'FULL';
  moduleStatuses?: Array<{ module: string; label?: string; status: string; summary?: string; findingCount?: number }>;
  apiGraphqlAssessment?: {
    discoveryStats?: { totalEndpoints?: number; restEndpoints?: number; graphqlEndpoints?: number; openApiSpecsFound?: number; publicDocsFound?: number; deprecatedVersionsFound?: number };
    inventory?: Array<{ endpoint: string; version?: string; methods?: string[]; authRequirement?: string; discoverySource?: string }>;
    graphqlResults?: Array<{ endpoint: string; introspectionEnabled?: boolean; ideExposed?: boolean; fieldSuggestionsEnabled?: boolean; batchQueriesAccepted?: boolean; typeCount?: number; queryCount?: number; mutationCount?: number; sensitiveFieldNames?: string[] }>;
    notTestedChecks?: Array<{ check: string; reason: string }>;
    coverageNote?: string;
    limitationsNote?: string;
  };
  paymentAssessment?: {
    productionOnlyMode?: boolean;
    testEnvironment?: string;
    authContextUsed?: string;
    providerDetectionStatus?: string;
    providersDetected?: string[];
    paymentRoutingEndpoints?: string[];
    paymentFlowMap?: Array<{ stage: string; status: string; endpoints?: string[]; notes?: string }>;
    notTestedChecks?: Array<{ check: string; reason: string }>;
    testCoverage?: {
      priceValidation?: { checked?: boolean; findingCount?: number };
      cartIntegrity?: { checked?: boolean; findingCount?: number };
      orderIntegrity?: { checked?: boolean; findingCount?: number };
      paymentVerification?: { checked?: boolean; findingCount?: number };
    };
    limitationsNote?: string;
  };
  browserAssessment?: {
    status?: string;
    authStatus?: string;
    authNote?: string;
    pagesVisitedCount?: number;
    pagesVisited?: Array<{ url: string; status: number; title?: string }>;
    discoveredApiEndpoints?: string[];
    paymentProvidersDetected?: string[];
    sanitizedHarCount?: number;
    sanitizedHarSample?: Array<{ url: string; method: string; status?: number; contentType?: string; blockedByGuard?: boolean }>;
    cookiesObservedCount?: number;
    sensitiveStorageKeys?: string[];
    blockedRequestsCount?: number;
    thirdPartyAllowedCount?: number;
    screenshotsCaptured?: number;
    cleanupCompleted?: boolean;
  };
  credentialVerification?: {
    configured?: boolean;
    authType?: string;
    accountA?: { status?: string; detail?: string };
    accountB?: { status?: string; detail?: string };
    browserAuth?: { status?: string; detail?: string };
  };
  /** Optional pre-generated (possibly SLM-assisted) executive narrative; falls back to the deterministic summary. */
  executiveNarrative?: string;
  findings: Array<Record<string, unknown>>;
}

/**
 * Builds the report's HTML source: a pure, synchronous function with no browser
 * dependency. This is the single source of truth for report content — tests can
 * assert directly on this HTML (including verifying redaction) without needing
 * to render or parse a PDF. `renderAssessmentPdf` below prints this same HTML
 * to PDF via headless Chromium.
 */
export function buildReportHtml(input: AssessmentReportInput): string {
  const confirmed = input.findings.filter((f) => String(f.classification ?? '').toUpperCase() === 'CONFIRMED' || (String(f.confidence ?? '').toUpperCase() === 'HIGH' && String(f.severity ?? '').toUpperCase() !== 'INFORMATIONAL'));
  const potential = input.findings.filter((f) => !confirmed.includes(f) && String(f.severity ?? '').toUpperCase() !== 'INFORMATIONAL');
  const informational = input.findings.filter((f) => !confirmed.includes(f) && !potential.includes(f));

  const enrichedAll = input.findings.map(enrichFinding);
  const reportSummary = buildReportSummary(enrichedAll, { host: input.host, environment: input.paymentAssessment?.testEnvironment, runMode: input.runMode });
  const riskColor = RISK_COLOR[reportSummary.riskRating] ?? RISK_COLOR.MEDIUM!;

  const sections: string[] = [];

  sections.push(`
  <section class="cover">
    <h1>${esc(input.title)}</h1>
    <p class="subtitle">PaymentProof &mdash; Authorized Security Assessment</p>
    ${kvTable([
      ['Target', esc(input.host)],
      ['Request', esc(input.requestId)],
      ['Run', esc(input.runId)],
      ['Status', statusBadge(input.status)],
      ...(input.runMode ? [['Run mode', esc(input.runMode)] as [string, string]] : []),
      ['Generated', esc(input.generatedAt.toISOString())],
      ['Findings', `${badge(`Confirmed: ${confirmed.length}`, SEVERITY_COLOR.HIGH)} ${badge(`Potential: ${potential.length}`, SEVERITY_COLOR.MEDIUM)} ${badge(`Informational: ${informational.length}`, SEVERITY_COLOR.INFORMATIONAL)}`],
    ])}
  </section>

  <section class="exec-summary" style="border-left-color:${riskColor.border}">
    <h2>Executive Summary</h2>
    <p>${badge(`Overall Risk Rating: ${reportSummary.riskRating}`, riskColor)} ${badge(`Security Posture Score: ${reportSummary.postureScore}/100`, { fg: '#1f2937', bg: '#f3f4f6', border: '#4b5563' })}</p>
    <p>${esc(input.executiveNarrative && input.executiveNarrative.trim().length > 0 ? input.executiveNarrative : reportSummary.executiveSummary)}</p>
    ${reportSummary.topRisks.length > 0 ? `<strong>Top Risks:</strong><ol>${reportSummary.topRisks.map((r) => `<li>${esc(r)}</li>`).join('')}</ol>` : ''}
  </section>

  <section>
    <h2>Summary</h2>
    <p>${esc(input.summary)}</p>
  </section>

  <section>
    <h2>Scope and Limitations</h2>
    <p>${esc(input.scopeNote)}</p>
  </section>`);

  if (input.credentialVerification) {
    const cv = input.credentialVerification;
    sections.push(`
    <section>
      <h2>Authentication &amp; Coverage Summary</h2>
      ${kvTable([
        ['Auth Type', esc(cv.authType ?? 'NONE')],
        ['Browser Auth', esc(cv.browserAuth?.status ?? 'UNAUTHENTICATED')],
        ...(cv.accountA ? ([['Account A API Auth', `${esc(cv.accountA.status ?? 'NOT_CONFIGURED')} &mdash; ${esc(cv.accountA.detail ?? '')}`]] as Array<[string, string]>) : []),
        ...(cv.accountB ? ([['Account B API Auth', `${esc(cv.accountB.status ?? 'NOT_CONFIGURED')} &mdash; ${esc(cv.accountB.detail ?? '')}`]] as Array<[string, string]>) : []),
      ])}
    </section>`);
  }

  if (input.moduleStatuses && input.moduleStatuses.length > 0) {
    sections.push(`
    <section>
      <h2>Module Execution Status</h2>
      <table class="list">
        <thead><tr><th>Module</th><th>Status</th><th>Summary</th></tr></thead>
        <tbody>${input.moduleStatuses.map((m) => `<tr><td>${esc(m.label ?? m.module)}</td><td>${statusBadge(m.status)}</td><td>${esc(m.summary ?? '')}</td></tr>`).join('')}</tbody>
      </table>
    </section>`);
  }

  if (input.apiGraphqlAssessment) {
    const ag = input.apiGraphqlAssessment;
    const ds = ag.discoveryStats;
    sections.push(`
    <section>
      <h2>Advanced API &amp; GraphQL Security Assessment</h2>
      ${ds ? kvTable([
        ['Discovery Stats', `Total=${ds.totalEndpoints ?? 0}, REST=${ds.restEndpoints ?? 0}, GraphQL=${ds.graphqlEndpoints ?? 0}, OpenAPI=${ds.openApiSpecsFound ?? 0}, Deprecated=${ds.deprecatedVersionsFound ?? 0}`],
      ]) : ''}
      ${ag.inventory && ag.inventory.length > 0 ? `
      <h3>REST &amp; API Inventory (${ag.inventory.length})</h3>
      <table class="list"><thead><tr><th>Methods</th><th>Endpoint</th><th>Version</th><th>Auth</th><th>Source</th></tr></thead>
      <tbody>${ag.inventory.slice(0, 60).map((ep) => `<tr><td>${esc((ep.methods ?? ['GET']).join(','))}</td><td class="mono">${esc(ep.endpoint)}</td><td>${esc(ep.version ?? 'unversioned')}</td><td>${esc(ep.authRequirement ?? 'UNKNOWN')}</td><td>${esc(ep.discoverySource ?? 'discovery')}</td></tr>`).join('')}</tbody></table>` : ''}
      ${ag.graphqlResults && ag.graphqlResults.length > 0 ? `
      <h3>GraphQL Discovery (${ag.graphqlResults.length})</h3>
      <table class="list"><thead><tr><th>Endpoint</th><th>Introspection</th><th>IDE</th><th>Suggestions</th><th>Batching</th><th>Types</th><th>Queries</th><th>Mutations</th></tr></thead>
      <tbody>${ag.graphqlResults.map((g) => `<tr><td class="mono">${esc(g.endpoint)}</td><td>${g.introspectionEnabled ? 'Yes' : 'No'}</td><td>${g.ideExposed ? 'Yes' : 'No'}</td><td>${g.fieldSuggestionsEnabled ? 'Yes' : 'No'}</td><td>${g.batchQueriesAccepted ? 'Yes' : 'No'}</td><td>${g.typeCount ?? 0}</td><td>${g.queryCount ?? 0}</td><td>${g.mutationCount ?? 0}</td></tr>`).join('')}</tbody></table>` : ''}
      ${ag.notTestedChecks && ag.notTestedChecks.length > 0 ? `<h3>Not-Tested Checks</h3><ul>${ag.notTestedChecks.map((nt) => `<li>${statusBadge('NOT_TESTED')} ${esc(nt.check)}: ${esc(nt.reason)}</li>`).join('')}</ul>` : ''}
      ${ag.coverageNote ? `<p><strong>Coverage:</strong> ${esc(ag.coverageNote)}</p>` : ''}
      ${ag.limitationsNote ? `<p><strong>Limitations:</strong> ${esc(ag.limitationsNote)}</p>` : ''}
    </section>`);
  }

  if (input.paymentAssessment) {
    const pa = input.paymentAssessment;
    const tc = pa.testCoverage;
    sections.push(`
    <section>
      <h2>Payment &amp; Price Integrity Assessment</h2>
      ${kvTable([
        ['Production-Only Safety Mode', pa.productionOnlyMode ? badge('ENABLED (mutating requests blocked)', { fg: '#14532d', bg: '#dcfce7', border: '#15803d' }) : badge('STANDARD', { fg: '#374151', bg: '#f9fafb', border: '#9ca3af' })],
        ...(pa.testEnvironment ? ([['Test Environment', esc(pa.testEnvironment)]] as Array<[string, string]>) : []),
        ...(pa.authContextUsed ? ([['Authentication Context', esc(pa.authContextUsed)]] as Array<[string, string]>) : []),
        ['Provider Detection Status', esc(pa.providerDetectionStatus ?? (pa.providersDetected?.length ? 'PROVIDER_DETECTED' : 'PROVIDER_NOT_OBSERVED'))],
        ['Payment Providers Detected', esc(pa.providersDetected && pa.providersDetected.length > 0 ? pa.providersDetected.join(', ') : 'None observed publicly')],
        ...(pa.paymentRoutingEndpoints && pa.paymentRoutingEndpoints.length > 0 ? ([['Payment Routing / Checkout Endpoints', esc(pa.paymentRoutingEndpoints.join(', '))]] as Array<[string, string]>) : []),
      ])}
      ${tc ? `
      <h3>Payment &amp; Price Integrity Test Coverage</h3>
      <table class="list"><tbody>
        <tr><td>Server-Side Price Validation</td><td>${tc.priceValidation?.checked ? `CHECKED (${tc.priceValidation.findingCount ?? 0} observation(s))` : 'NOT_TESTED (no client-submitted price evidence captured)'}</td></tr>
        <tr><td>Cart Integrity</td><td>${tc.cartIntegrity?.checked ? `CHECKED (${tc.cartIntegrity.findingCount ?? 0} observation(s))` : 'NOT_TESTED (no cart response evidence captured)'}</td></tr>
        <tr><td>Order/Payment Integrity</td><td>${tc.orderIntegrity?.checked ? `CHECKED (${tc.orderIntegrity.findingCount ?? 0} observation(s))` : 'NOT_TESTED (no order/payment response evidence captured)'}</td></tr>
        <tr><td>Payment Verification / Webhook Idempotency</td><td>${tc.paymentVerification?.checked ? `CHECKED (${tc.paymentVerification.findingCount ?? 0} observation(s))` : 'NOT_TESTED (no payment-related evidence captured)'}</td></tr>
      </tbody></table>` : ''}
      ${pa.paymentFlowMap && pa.paymentFlowMap.length > 0 ? `
      <h3>Payment Flow Map</h3>
      <ul>${pa.paymentFlowMap.map((st) => `<li><strong>${esc(st.stage)}</strong>: ${esc(st.status)}${st.endpoints && st.endpoints.length > 0 ? ` <span class="mono">[${esc(st.endpoints.join(', '))}]</span>` : ''}${st.notes ? ` &mdash; ${esc(st.notes)}` : ''}</li>`).join('')}</ul>` : ''}
      ${pa.notTestedChecks && pa.notTestedChecks.length > 0 ? `<h3>Prohibited / Not-Tested Payment Checks</h3><ul>${pa.notTestedChecks.map((nt) => `<li>${statusBadge('NOT_TESTED')} ${esc(nt.check)}: ${esc(nt.reason)}</li>`).join('')}</ul>` : ''}
      ${pa.limitationsNote ? `<p><strong>Limitations:</strong> ${esc(pa.limitationsNote)}</p>` : ''}
    </section>`);
  }

  if (input.browserAssessment) {
    const ba = input.browserAssessment;
    sections.push(`
    <section>
      <h2>Browser &amp; Network Assessment (Isolated Chromium)</h2>
      ${kvTable([
        ['Browser Status', `${statusBadge(ba.status ?? 'COMPLETED')} ${statusBadge(ba.authStatus ?? 'UNAUTHENTICATED')} ${ba.cleanupCompleted ? badge('Cleanup Verified', { fg: '#14532d', bg: '#dcfce7', border: '#15803d' }) : badge('Cleanup Pending', { fg: '#713f12', bg: '#fef3c7', border: '#a16207' })}`],
        ...(ba.authNote ? ([['Auth Note', esc(ba.authNote)]] as Array<[string, string]>) : []),
        ['Pages / Network / Third-Party / Blocked', `${ba.pagesVisitedCount ?? ba.pagesVisited?.length ?? 0} pages, ${ba.sanitizedHarCount ?? 0} sanitized events, ${ba.thirdPartyAllowedCount ?? 0} third-party allowed, ${ba.blockedRequestsCount ?? 0} blocked`],
        ['Cookies / Screenshots', `${ba.cookiesObservedCount ?? 0} cookies observed, ${ba.screenshotsCaptured ?? 0} screenshot(s)`],
        ...(ba.paymentProvidersDetected && ba.paymentProvidersDetected.length > 0 ? ([['Payment SDKs Observed', esc(ba.paymentProvidersDetected.join(', '))]] as Array<[string, string]>) : []),
        ...(ba.discoveredApiEndpoints && ba.discoveredApiEndpoints.length > 0 ? ([['Browser-Discovered APIs', esc(ba.discoveredApiEndpoints.slice(0, 25).join(', '))]] as Array<[string, string]>) : []),
        ...(ba.sensitiveStorageKeys && ba.sensitiveStorageKeys.length > 0 ? ([['Sensitive Storage Keys', esc(ba.sensitiveStorageKeys.join(', '))]] as Array<[string, string]>) : []),
      ])}
      ${ba.sanitizedHarSample && ba.sanitizedHarSample.length > 0 ? `
      <h3>Browser Network Sample</h3>
      <table class="list"><thead><tr><th>Method</th><th>Status</th><th>URL</th><th>Content-Type</th></tr></thead>
      <tbody>${ba.sanitizedHarSample.slice(0, 20).map((h) => `<tr><td>${esc(h.method)}</td><td>${h.blockedByGuard ? badge('BLOCKED', SEVERITY_COLOR.HIGH) : esc(String(h.status ?? 0))}</td><td class="mono">${esc(h.url)}</td><td>${esc(h.contentType ?? '')}</td></tr>`).join('')}</tbody></table>` : ''}
    </section>`);
  }

  sections.push(findingsSection('Confirmed Vulnerabilities', confirmed));
  sections.push(findingsSection('Potential Vulnerabilities', potential));
  sections.push(findingsSection('Informational Observations', informational));

  sections.push(`
  <section class="disclaimer">
    <p><strong>Important:</strong> This report contains bounded assessment observations, not proof that the target is secure.
    Only the explicitly approved modules and scope were assessed. Unavailable modules are not tested.</p>
  </section>`);

  const html = `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8" />
<style>
  * { box-sizing: border-box; }
  body { font-family: -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif; color: #111827; font-size: 10.5px; line-height: 1.5; margin: 0; }
  h1 { font-size: 20px; margin: 0 0 4px; }
  h2 { font-size: 14px; margin: 18px 0 8px; border-bottom: 1px solid #e5e7eb; padding-bottom: 4px; }
  h3 { font-size: 12px; margin: 12px 0 6px; }
  p { margin: 4px 0; }
  .subtitle { color: #6b7280; margin: 0 0 12px; font-size: 11px; }
  .muted { color: #6b7280; }
  .mono { font-family: 'SF Mono', Consolas, monospace; font-size: 9.5px; word-break: break-all; }
  .cover { margin-bottom: 8px; }
  .exec-summary { border-left: 4px solid; padding: 10px 14px; background: #fafafa; border-radius: 4px; page-break-inside: avoid; }
  section { page-break-inside: avoid; }
  table.kv { border-collapse: collapse; width: 100%; margin: 6px 0; }
  table.kv th { text-align: left; color: #6b7280; font-weight: 600; padding: 3px 10px 3px 0; vertical-align: top; width: 220px; white-space: nowrap; }
  table.kv td { padding: 3px 0; vertical-align: top; }
  table.list { border-collapse: collapse; width: 100%; margin: 6px 0 10px; }
  table.list th, table.list td { border: 1px solid #e5e7eb; padding: 4px 6px; text-align: left; vertical-align: top; }
  table.list th { background: #f9fafb; font-weight: 600; }
  ul, ol { margin: 4px 0; padding-left: 20px; }
  li { margin: 2px 0; }
  .badge { display: inline-block; border: 1px solid; border-radius: 3px; padding: 1px 7px; font-size: 9.5px; font-weight: 600; margin-right: 4px; white-space: nowrap; }
  .finding { border-left: 4px solid; padding: 8px 14px; margin: 10px 0; background: #fcfcfc; border-radius: 4px; page-break-inside: avoid; }
  .finding h3 { margin-top: 0; }
  .finding-badges { margin: 4px 0 6px; }
  .meta-line { font-size: 9.5px; color: #6b7280; }
  .repro, .evidence { background: #f9fafb; border: 1px solid #eee; border-radius: 4px; padding: 6px 10px; margin: 6px 0; }
  .evidence-row { display: flex; gap: 6px; font-family: 'SF Mono', Consolas, monospace; font-size: 9px; margin: 2px 0; word-break: break-all; }
  .evidence-key { color: #6b7280; min-width: 140px; flex-shrink: 0; }
  .remediation { background: #ecfdf5; border: 1px solid #a7f3d0; border-radius: 4px; padding: 6px 10px; }
  .disclaimer { margin-top: 16px; padding: 8px 12px; background: #fef3c7; border: 1px solid #fcd34d; border-radius: 4px; font-size: 9.5px; }
</style>
</head>
<body>
${sections.join('\n')}
</body>
</html>`;

  return html;
}

/** Renders the professional, developer-facing assessment report as a styled PDF via headless Chromium. */
export async function renderAssessmentPdf(input: AssessmentReportInput): Promise<{ bytes: Buffer; sha256: string }> {
  const html = buildReportHtml(input);
  const browser = await chromium.launch({ headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage'] });
  try {
    const page = await browser.newPage();
    await page.setContent(html, { waitUntil: 'load' });
    const bytes = await page.pdf({
      format: 'A4',
      printBackground: true,
      margin: { top: '16mm', bottom: '16mm', left: '14mm', right: '14mm' },
      displayHeaderFooter: true,
      headerTemplate: '<div></div>',
      footerTemplate: `<div style="font-size:8px;color:#9ca3af;width:100%;padding:0 14mm;display:flex;justify-content:space-between;">
        <span>PaymentProof &mdash; Authorized Security Assessment &mdash; Confidential</span>
        <span>Page <span class="pageNumber"></span> of <span class="totalPages"></span></span>
      </div>`,
    });
    return { bytes: Buffer.from(bytes), sha256: createHash('sha256').update(bytes).digest('hex') };
  } finally {
    await browser.close();
  }
}
