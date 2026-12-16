import { createHash } from 'node:crypto';

function pdfEscape(value: string): string {
  return value.replaceAll('\\', '\\\\').replaceAll('(', '\\(').replaceAll(')', '\\)').replace(/[^\x20-\x7E]/g, '?');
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
  findings: Array<Record<string, unknown>>;
}): { bytes: Buffer; sha256: string } {
  const confirmed = input.findings.filter((f) => String(f.classification ?? '').toUpperCase() === 'CONFIRMED' || (String(f.confidence ?? '').toUpperCase() === 'HIGH' && String(f.severity ?? '').toUpperCase() !== 'INFORMATIONAL'));
  const potential = input.findings.filter((f) => !confirmed.includes(f) && String(f.severity ?? '').toUpperCase() !== 'INFORMATIONAL');
  const informational = input.findings.filter((f) => !confirmed.includes(f) && !potential.includes(f));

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
    'SUMMARY',
    input.summary,
    '',
    'SCOPE AND LIMITATIONS',
    input.scopeNote,
    '',
  ];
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
      for (const ep of ag.inventory.slice(0, 25)) {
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
  const appendSection = (heading: string, items: Array<Record<string, unknown>>) => {
    lines.push(`${heading} (${items.length})`);
    if (items.length === 0) {
      lines.push('None observed.');
      lines.push('');
      return;
    }
    for (const [index, finding] of items.entries()) {
      const occ = Number(finding.occurrenceCount ?? 1);
      lines.push(
        `${index + 1}. [${String(finding.severity ?? 'UNRATED')} | ${String(finding.confidence ?? 'MEDIUM')}] ${String(finding.title ?? finding.code ?? 'Finding')}${occ > 1 ? ` (grouped x${occ})` : ''}`,
        ...(finding.endpoint ? [`Endpoint: ${String(finding.method ?? 'GET')} ${String(finding.endpoint)}`] : []),
        String(finding.description ?? ''),
        ...(finding.technicalImpact ? [`Impact: ${String(finding.technicalImpact)}`] : []),
        ...(finding.reproduction ? [`Reproduction: ${String(finding.reproduction)}`] : []),
        `Recommendation: ${String(finding.recommendation ?? 'Manual review required.')}`,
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
