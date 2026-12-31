/**
 * Machine-readable export formats for a completed assessment run: plain JSON
 * and SARIF 2.1.0 (the standard static-analysis-results format GitHub code
 * scanning and other tooling consumes). Both are built from the exact same
 * enriched/sanitized finding data the PDF report renders — no raw
 * `DeepScanRun.results` field is ever exposed directly, so neither export can
 * leak anything the PDF report wouldn't already show.
 */

import { buildReportSummary, enrichFinding, type EnrichedFinding, type ReportSeverity } from './report-model';
import type { AssessmentReportInput } from './pdf-report';

export interface AssessmentJsonReport {
  requestId: string;
  runId: string;
  host: string;
  status: string;
  generatedAt: string;
  summary: string;
  scopeNote: string;
  executiveNarrative?: string;
  reportSummary: ReturnType<typeof buildReportSummary>;
  findings: EnrichedFinding[];
  moduleStatuses?: AssessmentReportInput['moduleStatuses'];
  apiGraphqlAssessment?: AssessmentReportInput['apiGraphqlAssessment'];
  paymentAssessment?: AssessmentReportInput['paymentAssessment'];
  browserAssessment?: AssessmentReportInput['browserAssessment'];
  credentialVerification?: AssessmentReportInput['credentialVerification'];
}

/** Builds the downloadable JSON export from the same sanitized input the PDF renderer consumes. */
export function buildAssessmentJsonReport(input: AssessmentReportInput): AssessmentJsonReport {
  const findings = input.findings.map(enrichFinding);
  const reportSummary = buildReportSummary(findings, { host: input.host, environment: input.paymentAssessment?.testEnvironment, runMode: input.runMode });
  return {
    requestId: input.requestId,
    runId: input.runId,
    host: input.host,
    status: input.status,
    generatedAt: input.generatedAt.toISOString(),
    summary: input.summary,
    scopeNote: input.scopeNote,
    executiveNarrative: input.executiveNarrative,
    reportSummary,
    findings,
    moduleStatuses: input.moduleStatuses,
    apiGraphqlAssessment: input.apiGraphqlAssessment,
    paymentAssessment: input.paymentAssessment,
    browserAssessment: input.browserAssessment,
    credentialVerification: input.credentialVerification,
  };
}

const SARIF_LEVEL_BY_SEVERITY: Record<ReportSeverity, 'error' | 'warning' | 'note'> = {
  CRITICAL: 'error',
  HIGH: 'error',
  MEDIUM: 'warning',
  LOW: 'note',
  INFORMATIONAL: 'note',
};

function sarifLevel(finding: EnrichedFinding): 'error' | 'warning' | 'note' {
  if (finding.classification === 'NOT_TESTED') return 'note';
  return SARIF_LEVEL_BY_SEVERITY[finding.severity] ?? 'warning';
}

interface SarifRule {
  id: string;
  name: string;
  shortDescription: { text: string };
  fullDescription: { text: string };
  help: { text: string };
  defaultConfiguration: { level: 'error' | 'warning' | 'note' };
  properties: { tags: string[]; 'security-severity'?: string };
}

/** Builds a SARIF 2.1.0 document from the same sanitized input the PDF renderer consumes. */
export function buildAssessmentSarifReport(input: AssessmentReportInput): Record<string, unknown> {
  const findings = input.findings.map(enrichFinding);

  const rulesById = new Map<string, SarifRule>();
  for (const finding of findings) {
    if (rulesById.has(finding.code)) continue;
    const tags = [finding.cwe, finding.owasp].filter((tag): tag is string => Boolean(tag));
    rulesById.set(finding.code, {
      id: finding.code,
      name: finding.title,
      shortDescription: { text: finding.title },
      fullDescription: { text: finding.description || finding.attackerNarrative },
      help: { text: finding.developerRemediation },
      defaultConfiguration: { level: sarifLevel(finding) },
      properties: { tags },
    });
  }

  const results = findings.map((finding) => ({
    ruleId: finding.code,
    level: sarifLevel(finding),
    message: { text: finding.description || finding.title },
    locations: finding.endpoint
      ? [{ physicalLocation: { artifactLocation: { uri: finding.endpoint } } }]
      : [],
    properties: {
      classification: finding.classification,
      confidence: finding.confidence,
      severity: finding.severity,
      ...(finding.method ? { method: finding.method } : {}),
    },
  }));

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'PaymentProof',
            version: '0.1.0',
            rules: Array.from(rulesById.values()),
          },
        },
        originalUriBaseIds: {
          TARGET: { uri: `https://${input.host}/` },
        },
        results,
        properties: {
          requestId: input.requestId,
          runId: input.runId,
          host: input.host,
          status: input.status,
          generatedAt: input.generatedAt.toISOString(),
        },
      },
    ],
  };
}
