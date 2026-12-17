import { createHash } from 'node:crypto';
import { redactSensitiveText } from './production-safety-guard';
import { buildReportSummary, enrichFinding, type EnrichedFinding } from './report-model';

function pdfEscape(value: string): string {
  return value.replaceAll('\\', '\\\\').replaceAll('(', '\\(').replaceAll(')', '\\)').replace(/[^\x20-\x7E]/g, '?');
}

function formatEvidenceLines(ev: unknown, evRec: Record<string, unknown> | null): string[] {
  const out: string[] = [];
  if (ev && typeof ev === 'object') {
    const parts: string[] = [];
    for (const [k, v] of Object.entries(ev as Record<string, unknown>)) {
      if (v === undefined || v === null || v === '' || k === 'module') continue;
      if (Array.isArray(v)) {
        if (v.length > 0) parts.push(`${k}=${v.slice(0, 8).map((x) => redactSensitiveText(String(x))).join(', ')}`);
      } else if (typeof v === 'object') {
        parts.push(`${k}=${redactSensitiveText(JSON.stringify(v)).slice(0, 140)}`);
      } else {
        parts.push(`${k}=${redactSensitiveText(String(v)).slice(0, 180)}`);
      }
    }
    if (parts.length > 0) {
      out.push(`Evidence: ${parts.join(' | ')}`);
    }
  }
  if (evRec?.bodyExcerpt) {
    out.push(`Observed Excerpt: ${redactSensitiveText(String(evRec.bodyExcerpt)).slice(0, 220)}`);
  }
  if (evRec?.sanitizedRequestBody) {
    out.push(`Sanitized Request Body: ${redactSensitiveText(String(evRec.sanitizedRequestBody)).slice(0, 220)}`);
  }
  if (evRec?.sanitizedResponseBody) {
    out.push(`Sanitized Response Body: ${redactSensitiveText(String(evRec.sanitizedResponseBody)).slice(0, 220)}`);
  }
  if (evRec?.testEnvironment) {
    out.push(`Test Environment: ${String(evRec.testEnvironment)}`);
  }
  if (evRec?.sha256) {
    out.push(`Evidence SHA-256: ${String(evRec.sha256)}`);
  }
  return out;
}

/** Small dependency-free PDF renderer for redacted assessment summaries. */
export function renderAssessmentPdf(input: {
  title: string;
  generatedAt: Date;
  requestId: string;
  runId: string;
  host: string;
  status: string;
  summary: string;
  scopeNote: string;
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
}): { bytes: Buffer; sha256: string } {
  const confirmed = input.findings.filter((f) => String(f.classification ?? '').toUpperCase() === 'CONFIRMED' || (String(f.confidence ?? '').toUpperCase() === 'HIGH' && String(f.severity ?? '').toUpperCase() !== 'INFORMATIONAL'));
  const potential = input.findings.filter((f) => !confirmed.includes(f) && String(f.severity ?? '').toUpperCase() !== 'INFORMATIONAL');
  const informational = input.findings.filter((f) => !confirmed.includes(f) && !potential.includes(f));

  // Professional report model: enrich every finding with attacker narrative,
  // reproduction, CWE/OWASP/CVSS and developer remediation, and derive the
  // executive summary + overall risk rating.
  const enrichedAll = input.findings.map(enrichFinding);
  const reportSummary = buildReportSummary(enrichedAll, { host: input.host, environment: input.paymentAssessment?.testEnvironment });

  const lines = [
    input.title,
    'PaymentProof - Authorized Security Assessment',
    '',
    `Target: ${input.host}`,
    `Request: ${input.requestId}`,
    `Run: ${input.runId}`,
    `Status: ${input.status}`,
    `Generated: ${input.generatedAt.toISOString()}`,
    `Counts: Confirmed=${confirmed.length}, Potential=${potential.length}, Informational=${informational.length}`,
    '',
    'EXECUTIVE SUMMARY',
    `Overall Risk Rating: ${reportSummary.riskRating} | Security Posture Score: ${reportSummary.postureScore}/100`,
    input.executiveNarrative && input.executiveNarrative.trim().length > 0 ? input.executiveNarrative : reportSummary.executiveSummary,
    ...(reportSummary.topRisks.length > 0 ? ['', 'Top Risks:', ...reportSummary.topRisks.map((r, index) => `  ${index + 1}. ${r}`)] : []),
    '',
    'SUMMARY',
    input.summary,
    '',
    'SCOPE AND LIMITATIONS',
    input.scopeNote,
    '',
  ];
  if (input.credentialVerification) {
    const cv = input.credentialVerification;
    lines.push('AUTHENTICATION & COVERAGE SUMMARY');
    lines.push(`Auth Type: ${cv.authType ?? 'NONE'} | Browser Auth: ${cv.browserAuth?.status ?? 'UNAUTHENTICATED'}`);
    if (cv.accountA) lines.push(`Account A API Auth: ${cv.accountA.status ?? 'NOT_CONFIGURED'} - ${cv.accountA.detail ?? ''}`);
    if (cv.accountB) lines.push(`Account B API Auth: ${cv.accountB.status ?? 'NOT_CONFIGURED'} - ${cv.accountB.detail ?? ''}`);
    lines.push('');
  }
  if (input.moduleStatuses && input.moduleStatuses.length > 0) {
    lines.push('MODULE EXECUTION STATUS');
    for (const mod of input.moduleStatuses) {
      lines.push(`- ${mod.label ?? mod.module}: ${mod.status}${mod.summary ? ' - ' + mod.summary : ''}`);
    }
    lines.push('');
  }
  if (input.apiGraphqlAssessment) {
    const ag = input.apiGraphqlAssessment;
    lines.push('ADVANCED API & GRAPHQL SECURITY ASSESSMENT');
    if (ag.discoveryStats) {
      lines.push(
        `Discovery Stats: Total=${ag.discoveryStats.totalEndpoints ?? 0}, REST=${ag.discoveryStats.restEndpoints ?? 0}, GraphQL=${ag.discoveryStats.graphqlEndpoints ?? 0}, OpenAPI=${ag.discoveryStats.openApiSpecsFound ?? 0}, Deprecated=${ag.discoveryStats.deprecatedVersionsFound ?? 0}`,
      );
    }
    if (ag.inventory && ag.inventory.length > 0) {
      lines.push(`REST & API Inventory (${ag.inventory.length} endpoint(s)):`);
      for (const ep of ag.inventory.slice(0, 40)) {
        lines.push(`  - [${(ep.methods ?? ['GET']).join(',')}] ${ep.endpoint} (v=${ep.version ?? 'unversioned'}, auth=${ep.authRequirement ?? 'UNKNOWN'}, src=${ep.discoverySource ?? 'discovery'})`);
      }
    }
    if (ag.graphqlResults && ag.graphqlResults.length > 0) {
      lines.push(`GraphQL Discovery (${ag.graphqlResults.length} endpoint(s)):`);
      for (const gql of ag.graphqlResults) {
        lines.push(`  - ${gql.endpoint}: introspection=${Boolean(gql.introspectionEnabled)}, ide=${Boolean(gql.ideExposed)}, suggestions=${Boolean(gql.fieldSuggestionsEnabled)}, batching=${Boolean(gql.batchQueriesAccepted)}, types=${gql.typeCount ?? 0}, queries=${gql.queryCount ?? 0}, mutations=${gql.mutationCount ?? 0}`);
      }
    }
    if (ag.notTestedChecks && ag.notTestedChecks.length > 0) {
      lines.push('Not-Tested Checks:');
      for (const nt of ag.notTestedChecks) {
        lines.push(`  - [NOT_TESTED] ${nt.check}: ${nt.reason}`);
      }
    }
    if (ag.coverageNote) lines.push(`Coverage: ${ag.coverageNote}`);
    if (ag.limitationsNote) lines.push(`Limitations: ${ag.limitationsNote}`);
    lines.push('');
  }
  if (input.paymentAssessment) {
    const pa = input.paymentAssessment;
    lines.push('PAYMENT & E-COMMERCE SECURITY ASSESSMENT');
    lines.push(`Production-Only Safety Mode: ${pa.productionOnlyMode ? 'ENABLED (mutating checkout/payment/refund/webhook requests blocked)' : 'STANDARD'}`);
    if (pa.testEnvironment) lines.push(`Test Environment: ${pa.testEnvironment}`);
    if (pa.authContextUsed) lines.push(`Authentication Context: ${pa.authContextUsed}`);
    if (pa.testCoverage) {
      const tc = pa.testCoverage;
      lines.push('Payment & Price Integrity Test Coverage:');
      lines.push(`  - Server-Side Price Validation: ${tc.priceValidation?.checked ? `CHECKED (${tc.priceValidation.findingCount ?? 0} observation(s))` : 'NOT_TESTED (no client-submitted price evidence captured)'}`);
      lines.push(`  - Cart Integrity: ${tc.cartIntegrity?.checked ? `CHECKED (${tc.cartIntegrity.findingCount ?? 0} observation(s))` : 'NOT_TESTED (no cart response evidence captured)'}`);
      lines.push(`  - Order/Payment Integrity: ${tc.orderIntegrity?.checked ? `CHECKED (${tc.orderIntegrity.findingCount ?? 0} observation(s))` : 'NOT_TESTED (no order/payment response evidence captured)'}`);
      lines.push(`  - Payment Verification / Webhook Idempotency: ${tc.paymentVerification?.checked ? `CHECKED (${tc.paymentVerification.findingCount ?? 0} observation(s))` : 'NOT_TESTED (no payment-related evidence captured)'}`);
    }
    lines.push(`Provider Detection Status: ${pa.providerDetectionStatus ?? (pa.providersDetected?.length ? 'PROVIDER_DETECTED' : 'PROVIDER_NOT_OBSERVED')}`);
    lines.push(`Payment Providers Detected: ${pa.providersDetected && pa.providersDetected.length > 0 ? pa.providersDetected.join(', ') : 'None observed publicly'}`);
    if (pa.paymentRoutingEndpoints && pa.paymentRoutingEndpoints.length > 0) {
      lines.push(`Payment Routing / Checkout Endpoints: ${pa.paymentRoutingEndpoints.join(', ')}`);
    }
    if (pa.paymentFlowMap && pa.paymentFlowMap.length > 0) {
      lines.push('Payment Flow Map:');
      for (const st of pa.paymentFlowMap) {
        const eps = st.endpoints && st.endpoints.length > 0 ? ` [${st.endpoints.join(', ')}]` : '';
        lines.push(`  - ${st.stage}: ${st.status}${eps}${st.notes ? ` - ${st.notes}` : ''}`);
      }
    }
    if (pa.notTestedChecks && pa.notTestedChecks.length > 0) {
      lines.push('Prohibited / Not-Tested Payment Checks:');
      for (const nt of pa.notTestedChecks) {
        lines.push(`  - [NOT_TESTED] ${nt.check}: ${nt.reason}`);
      }
    }
    if (pa.limitationsNote) lines.push(`Limitations: ${pa.limitationsNote}`);
    lines.push('');
  }
  if (input.browserAssessment) {
    const ba = input.browserAssessment;
    lines.push('BROWSER & NETWORK ASSESSMENT (ISOLATED CHROMIUM)');
    lines.push(`Browser Status: ${ba.status ?? 'COMPLETED'} | Auth Status: ${ba.authStatus ?? 'UNAUTHENTICATED'} | Cleanup: ${ba.cleanupCompleted ? 'VERIFIED' : 'PENDING'}`);
    if (ba.authNote) lines.push(`Auth Note: ${ba.authNote}`);
    lines.push(`Pages Visited: ${ba.pagesVisitedCount ?? ba.pagesVisited?.length ?? 0} | Sanitized Network Events: ${ba.sanitizedHarCount ?? 0} | Third-Party Static Allowed: ${ba.thirdPartyAllowedCount ?? 0} | Unsafe/Out-of-Scope Blocked: ${ba.blockedRequestsCount ?? 0}`);
    lines.push(`Browser Cookies Observed: ${ba.cookiesObservedCount ?? 0} | Screenshots Captured: ${ba.screenshotsCaptured ?? 0}`);
    if (ba.paymentProvidersDetected && ba.paymentProvidersDetected.length > 0) {
      lines.push(`Browser Payment SDKs Observed: ${ba.paymentProvidersDetected.join(', ')}`);
    }
    if (ba.discoveredApiEndpoints && ba.discoveredApiEndpoints.length > 0) {
      lines.push(`Browser-Discovered APIs: ${ba.discoveredApiEndpoints.slice(0, 25).join(', ')}`);
    }
    if (ba.sanitizedHarSample && ba.sanitizedHarSample.length > 0) {
      lines.push('Browser Network Sample:');
      for (const h of ba.sanitizedHarSample.slice(0, 12)) {
        lines.push(`  - [${h.method} ${h.blockedByGuard ? 'BLOCKED' : (h.status ?? 0)}] ${h.url}${h.contentType ? ` (${h.contentType})` : ''}`);
      }
    }
    if (ba.sensitiveStorageKeys && ba.sensitiveStorageKeys.length > 0) {
      lines.push(`Sensitive Storage Keys: ${ba.sensitiveStorageKeys.join(', ')}`);
    }
    lines.push('');
  }
  const appendSection = (heading: string, items: Array<Record<string, unknown>>) => {
    lines.push(`${heading} (${items.length})`);
    if (items.length === 0) {
      lines.push('None observed.');
      lines.push('');
      return;
    }
    for (const [index, finding] of items.entries()) {
      const e: EnrichedFinding = enrichFinding(finding);
      const occ = e.occurrenceCount;
      lines.push(
        `${index + 1}. [${e.severity} | ${e.confidence} | ${e.classification}] ${e.title}${occ > 1 ? ` (grouped x${occ})` : ''}`,
        ...(e.cwe || e.owasp ? [`Classification: ${[e.cwe, e.owasp].filter(Boolean).join(' | ')}`] : []),
        ...(e.cvssVector ? [`CVSS: ${e.cvssVector}`] : []),
        ...(e.endpoint ? [`Affected: ${e.method ?? 'GET'} ${e.endpoint}`] : []),
        e.description,
        `What an attacker can do: ${e.attackerNarrative}`,
        'Reproduction:',
        ...e.reproductionSteps.map((step, stepIndex) => `  ${stepIndex + 1}. ${step}`),
        ...formatEvidenceLines(e.evidence, e.evidenceRecord ?? null),
        `Developer Remediation: ${e.developerRemediation}`,
        '',
      );
    }
  };
  appendSection('CONFIRMED VULNERABILITIES', confirmed);
  appendSection('POTENTIAL VULNERABILITIES', potential);
  appendSection('INFORMATIONAL OBSERVATIONS', informational);
  lines.push(
    'IMPORTANT: This report contains bounded assessment observations, not proof that the target is secure.',
    'Only the explicitly approved modules and scope were assessed. Unavailable modules are not tested.',
  );

  const wrapped: string[] = [];
  for (const line of lines) {
    if (!line) { wrapped.push(''); continue; }
    let rest = line;
    while (rest.length > 92) {
      let split = rest.lastIndexOf(' ', 92);
      if (split < 20) split = 92;
      wrapped.push(rest.slice(0, split));
      rest = rest.slice(split).trimStart();
    }
    wrapped.push(rest);
  }
  const pageChunks: string[][] = [];
  for (let index = 0; index < wrapped.length; index += 48) {
    pageChunks.push(wrapped.slice(index, index + 48));
  }
  if (pageChunks.length === 0) pageChunks.push([]);

  const objects: string[] = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [' + pageChunks.map((_, index) => String(4 + index * 2) + ' 0 R').join(' ') + '] /Count ' + pageChunks.length + ' >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
  ];
  for (let index = 0; index < pageChunks.length; index++) {
    const pageNumber = 4 + index * 2;
    const contentNumber = pageNumber + 1;
    const commands = ['BT', '/F1 9 Tf', '48 790 Td', '12 TL'];
    for (const line of pageChunks[index]!) commands.push('(' + pdfEscape(line) + ') Tj', 'T*');
    commands.push('ET');
    const stream = commands.join('\n');
    objects.push('<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Resources << /Font << /F1 3 0 R >> >> /Contents ' + contentNumber + ' 0 R >>');
    objects.push('<< /Length ' + Buffer.byteLength(stream, 'ascii') + ' >>\nstream\n' + stream + '\nendstream');
  }
  let pdf = '%PDF-1.4\n';
  const offsets = [0];
  for (let index = 0; index < objects.length; index++) {
    offsets.push(Buffer.byteLength(pdf, 'ascii'));
    pdf += String(index + 1) + ' 0 obj\n' + objects[index] + '\nendobj\n';
  }
  const xrefOffset = Buffer.byteLength(pdf, 'ascii');
  pdf += 'xref\n0 ' + (objects.length + 1) + '\n0000000000 65535 f \n';
  for (const offset of offsets.slice(1)) pdf += String(offset).padStart(10, '0') + ' 00000 n \n';
  pdf += 'trailer\n<< /Size ' + (objects.length + 1) + ' /Root 1 0 R >>\nstartxref\n' + xrefOffset + '\n%%EOF';
  const bytes = Buffer.from(pdf, 'ascii');
  return { bytes, sha256: createHash('sha256').update(bytes).digest('hex') };
}
