import { createHash } from 'node:crypto';

function pdfEscape(value: string): string {
  return value.replace(/\\\\/g, '\\\\\\\\').replace(/\\(/g, '\\\\(').replace(/\\)/g, '\\\\)').replace(/[^\\x20-\\x7E]/g, '?');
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
  findings: Array<Record<string, unknown>>;
}): { bytes: Buffer; sha256: string } {
  const lines = [
    input.title,
    'PaymentProof - Authorized Security Assessment',
    '',
    `Target: ${input.host}`,
    `Request: ${input.requestId}`,
    `Run: ${input.runId}`,
    `Status: ${input.status}`,
    `Generated: ${input.generatedAt.toISOString()}`,
    '',
    'SUMMARY',
    input.summary,
    '',
    'SCOPE AND LIMITATIONS',
    input.scopeNote,
    '',
    `FINDINGS (${input.findings.length})`,
  ];
  for (const [index, finding] of input.findings.entries()) {
    lines.push(
      `${index + 1}. [${String(finding.severity ?? 'UNRATED')}] ${String(finding.title ?? finding.code ?? 'Finding')}`,
      String(finding.description ?? ''),
      `Recommendation: ${String(finding.recommendation ?? 'Manual review required.')}`,
      '',
    );
  }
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
  const pageLines = wrapped.slice(0, 48);
  const commands = ['BT', '/F1 9 Tf', '48 790 Td', '12 TL'];
  for (const line of pageLines) commands.push(`(${pdfEscape(line)}) Tj`, 'T*');
  commands.push('ET');
  const stream = commands.join('\\n');
  const objects = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    `<< /Length ${Buffer.byteLength(stream, 'ascii')} >>\\nstream\\n${stream}\\nendstream`,
  ];
  let pdf = '%PDF-1.4\\n';
  const offsets = [0];
  for (let i = 0; i < objects.length; i++) {
    offsets.push(Buffer.byteLength(pdf, 'ascii'));
    pdf += `${i + 1} 0 obj\\n${objects[i]}\\nendobj\\n`;
  }
  const xrefOffset = Buffer.byteLength(pdf, 'ascii');
  pdf += `xref\\n0 ${objects.length + 1}\\n0000000000 65535 f \\n`;
  for (const offset of offsets.slice(1)) pdf += `${String(offset).padStart(10, '0')} 00000 n \\n`;
  pdf += `trailer\\n<< /Size ${objects.length + 1} /Root 1 0 R >>\\nstartxref\\n${xrefOffset}\\n%%EOF`;
  const bytes = Buffer.from(pdf, 'ascii');
  return { bytes, sha256: createHash('sha256').update(bytes).digest('hex') };
}
