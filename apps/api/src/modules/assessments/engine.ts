import { prisma, type Assessment, type Severity as DbSeverity, type Target } from '@paymentproof/database';
import { NetworkPolicyError, redactHeaders, safeFetch, type SafeResponse } from '@paymentproof/security-utils';
import { activeIndicatorsModule } from '../../lib/active-indicators';
import { checkoutDiscoveryModule, providerDetectionModule } from '../../lib/checkout-discovery';
import { logger } from '../../lib/logger';
import { isLabHostAllowed, networkPolicyFor } from '../../lib/network';
import { availabilityModule, cookiesModule, dnsModule, headersModule, scriptsModule, tlsModule, type ScanFinding, type ScanModule } from '../../lib/scan-modules';
import { websiteCrawlModule } from '../../lib/website-crawler';
import { ensureLabMerchant } from '../lab-merchant/service';
import { PP_TEST_CODES, runPpTest, type PpTestResult } from '../lab-merchant/pp-tests';
import { knowledgeForCode } from '../deep-scan-requests/report-model';

/**
 * Executes every QUEUED ScanJob for an approved, started Assessment. Called
 * fire-and-forget from POST /assessments/:id/start — this platform runs no
 * separate worker process or external queue (consistent with "no Docker" and
 * the embedded-postgres-only setup elsewhere), so a job that is RUNNING when
 * the API process restarts will be left RUNNING; re-starting the assessment
 * after a restart re-queues and re-runs it. Acceptable for this deployment
 * model; documented in documentation/testing-methodology.md.
 */
export async function runAssessment(assessmentId: string): Promise<void> {
  const assessment = await prisma.assessment.findUnique({ where: { id: assessmentId } });
  if (!assessment || assessment.status !== 'RUNNING') return;
  const target = await prisma.target.findUnique({ where: { id: assessment.targetId } });
  if (!target) return;

  const jobs = await prisma.scanJob.findMany({ where: { assessmentId, status: 'QUEUED' }, orderBy: { createdAt: 'asc' } });
  const scopeRules = await prisma.assessmentScope.findMany({ where: { assessmentId } });
  const includePatterns = scopeRules.filter((r) => r.type === 'INCLUDE').map((r) => r.hostPattern);
  const excludePatterns = scopeRules.filter((r) => r.type === 'EXCLUDE').map((r) => r.hostPattern);
  const assessmentPolicy = networkPolicyFor({
    environment: target.environment,
    domain: target.domain,
    include: includePatterns.length ? includePatterns : target.approvedScope,
    exclude: excludePatterns,
  });

  let page: { res: SafeResponse; html: string; redacted: Record<string, string | string[]>; finalUrl: URL } | null = null;
  const needsPage = jobs.some((j) => ['PASSIVE_HTTP', 'TLS_INSPECTION', 'SECURITY_HEADERS', 'COOKIE_INSPECTION', 'SCRIPT_INVENTORY', 'WEBSITE_CRAWL', 'CHECKOUT_DISCOVERY', 'PROVIDER_DETECTION', 'API_SECURITY_ACTIVE'].includes(j.method));
  let pageError: NetworkPolicyError | Error | null = null;
  if (needsPage) {
    try {
      const res = await safeFetch(target.url, assessmentPolicy, { timeoutMs: 12_000, maxBytes: 2 * 1024 * 1024, maxRedirects: 5, headers: { accept: 'text/html,*/*' } });
      const finalUrl = new URL(res.url);
      const html = res.headers['content-type']?.toString().includes('html') ? res.body.toString('utf8') : '';
      const redacted = redactHeaders(res.headers as Record<string, string | string[] | undefined>);
      page = { res, html, redacted, finalUrl };
    } catch (e) {
      pageError = e as Error;
    }
  }

  for (const job of jobs) {
    await prisma.scanJob.update({ where: { id: job.id }, data: { status: 'RUNNING', startedAt: new Date() } });
    try {
      switch (job.method) {
        case 'PASSIVE_HTTP':
          await storeModule(assessment, job.id, page ? availabilityModule(page.res) : failedModule('availability', pageError));
          break;
        case 'TLS_INSPECTION':
          await storeModule(assessment, job.id, page ? tlsModule(page.finalUrl, page.res) : failedModule('tls', pageError));
          break;
        case 'SECURITY_HEADERS':
          await storeModule(assessment, job.id, page ? headersModule(page.redacted) : failedModule('headers', pageError));
          break;
        case 'COOKIE_INSPECTION':
          await storeModule(assessment, job.id, page ? cookiesModule(page.redacted, page.finalUrl.protocol === 'https:') : failedModule('cookies', pageError));
          break;
        case 'SCRIPT_INVENTORY':
          await storeModule(assessment, job.id, page ? scriptsModule(page.html, page.finalUrl) : failedModule('scripts', pageError));
          break;
        case 'WEBSITE_CRAWL': {
          if (page) {
            const crawlMod = await websiteCrawlModule(page.res.url, {
              policy: assessmentPolicy,
              maxPages: 25,
              maxDepth: 3,
              maxResources: 25,
              rateLimitPerMinute: assessment.rateLimitPerMinute,
              initialSeedResponse: page.res,
              shouldAbort: async () => {
                const cur = await prisma.assessment.findUnique({ where: { id: assessmentId }, select: { status: true } });
                return cur?.status !== 'RUNNING';
              },
            });
            await storeModule(assessment, job.id, crawlMod);
          } else {
            await storeModule(assessment, job.id, failedModule('website_crawl', pageError));
          }
          break;
        }
        case 'CHECKOUT_DISCOVERY':
          await storeModule(assessment, job.id, page ? checkoutDiscoveryModule(page.html, page.finalUrl) : failedModule('checkout_discovery', pageError));
          break;
        case 'PROVIDER_DETECTION':
          await storeModule(assessment, job.id, page ? await providerDetectionModule(page.html, page.finalUrl) : failedModule('provider_detection', pageError));
          break;
        case 'API_SECURITY_ACTIVE': {
          if (page) {
            await storeModule(assessment, job.id, await activeIndicatorsModule(page.finalUrl, page.html, assessmentPolicy));
          } else {
            await storeModule(assessment, job.id, failedModule('active_indicators', pageError));
          }
          break;
        }
        case 'WEBHOOK_VALIDATION':
          await runPpGroup(assessment, target, job.id, ['PP-002', 'PP-004', 'PP-006']);
          break;
        case 'PAYMENT_LOGIC':
          await runPpGroup(assessment, target, job.id, ['PP-001', 'PP-003', 'PP-005', 'PP-007', 'PP-008', 'PP-010', 'PP-011']);
          break;
        case 'FULFILMENT_AUTHORIZATION':
          await runPpGroup(assessment, target, job.id, ['PP-009', 'PP-012']);
          break;
        case 'ZAP_BASELINE':
          await prisma.scanResult.create({ data: { organizationId: assessment.organizationId, scanJobId: job.id, module: 'zap_baseline', data: { configured: false, note: 'OWASP ZAP integration is not configured in this deployment.' } } });
          break;
        default:
          break;
      }
      await prisma.scanJob.update({ where: { id: job.id }, data: { status: 'SUCCEEDED', finishedAt: new Date(), progress: 100 } });
    } catch (e) {
      logger.error({ err: e, assessmentId, jobId: job.id, method: job.method }, 'scan job failed');
      await prisma.scanJob.update({ where: { id: job.id }, data: { status: 'FAILED', finishedAt: new Date(), error: (e as Error).message } });
    }
  }

  await prisma.assessment.updateMany({ where: { id: assessmentId, status: 'RUNNING' }, data: { status: 'COMPLETED', completedAt: new Date() } });
}

function failedModule(name: string, error: Error | null): ScanModule {
  return { module: name, summary: `Could not fetch the target: ${error?.message ?? 'unknown error'}`, findings: [], data: { error: error?.message } };
}

async function storeModule(assessment: Assessment, scanJobId: string, module: ScanModule): Promise<void> {
  await prisma.scanResult.create({ data: { organizationId: assessment.organizationId, scanJobId, module: module.module, data: module as unknown as object } });
  for (const finding of module.findings) {
    await createFindingFromScan(assessment, finding);
  }
}

async function createFindingFromScan(assessment: Assessment, f: ScanFinding): Promise<void> {
  const kb = knowledgeForCode(f.code);
  const refs = [kb.cwe, kb.owasp].filter(Boolean).join(' | ');
  await prisma.finding.create({
    data: {
      organizationId: assessment.organizationId,
      assessmentId: assessment.id,
      title: f.title,
      description: f.description,
      affectedComponent: assessment.targetId,
      technicalDetails: `${f.description}\n\nWhat an attacker can do: ${kb.attackerNarrative}${refs ? `\n\nReferences: ${refs}` : ''}`,
      businessImpact: kb.attackerNarrative,
      severity: f.severity as DbSeverity,
      confidence: 'HIGH',
      status: 'CONFIRMED',
      source: 'DEEP_TEST',
      cvssVector: kb.cvssVector ?? null,
      severityRationale: `Directly observed during an authorized deep assessment (${f.code}).`,
      recommendation: `${f.recommendation}${kb.developerRemediation && kb.developerRemediation !== f.recommendation ? `\n\nDeveloper remediation: ${kb.developerRemediation}` : ''}`,
      retestInstructions: 'Re-run this assessment after remediation; the finding must no longer be present.',
    },
  });
}

async function runPpGroup(assessment: Assessment, target: Target, scanJobId: string, codes: readonly string[]): Promise<void> {
  const notApplicable = target.environment !== 'LOCAL_LAB' || !isLabHostAllowed(target.domain);
  const results: PpTestResult[] = [];
  if (notApplicable) {
    for (const code of codes) {
      results.push({
        testCode: code,
        name: code,
        status: 'SKIPPED',
        expectedResult: 'N/A — requires the built-in mock merchant lab.',
        observedResult: 'Skipped: payment-logic/webhook/fulfilment tests only run against a LOCAL_LAB target wired to the mock merchant lab, never a real target.',
        evidence: { targetEnvironment: target.environment },
      });
    }
  } else {
    const merchant = await ensureLabMerchant(assessment.organizationId, target.id);
    for (const code of codes) {
      if (!PP_TEST_CODES.includes(code)) continue;
      results.push(await runPpTest(code, merchant));
    }
  }

  await prisma.scanResult.create({ data: { organizationId: assessment.organizationId, scanJobId, module: 'payment_tests', data: { results } as unknown as object } });

  for (const r of results) {
    const vulnerability = await prisma.vulnerability.findUnique({ where: { code: r.testCode } });
    await prisma.paymentTest.create({
      data: {
        organizationId: assessment.organizationId,
        assessmentId: assessment.id,
        testCode: r.testCode,
        name: r.name,
        requiredAuthorization: 'DEEP',
        environment: target.environment,
        status: r.status === 'PASSED' ? 'PASSED' : r.status === 'SKIPPED' ? 'SKIPPED' : 'FAILED',
        expectedResult: r.expectedResult,
        observedResult: r.observedResult,
        severity: r.status === 'FAILED' ? (r.severity as DbSeverity) : null,
        startedAt: new Date(),
        finishedAt: new Date(),
      },
    });
    if (r.status === 'FAILED' && vulnerability) {
      const kb = knowledgeForCode(r.testCode);
      await prisma.finding.create({
        data: {
          organizationId: assessment.organizationId,
          assessmentId: assessment.id,
          vulnerabilityId: vulnerability.id,
          title: vulnerability.title,
          description: vulnerability.description,
          affectedComponent: 'Mock merchant lab (payment/webhook/order logic)',
          technicalDetails: `Expected: ${r.expectedResult}\nObserved: ${r.observedResult}\n\nWhat an attacker can do: ${kb.attackerNarrative}`,
          businessImpact: `${kb.attackerNarrative} Demonstrated against the built-in mock merchant lab; the same logic class in the real backend would let an attacker get an order marked paid, fulfilled or reconciled without a correct settled payment.`,
          severity: vulnerability.defaultSeverity,
          confidence: 'HIGH',
          status: 'CONFIRMED',
          source: 'DEEP_TEST',
          cvssVector: kb.cvssVector ?? null,
          severityRationale: `Reproduced ${r.testCode} against the mock merchant lab with its vulnerable demonstration mode enabled.`,
          recommendation: vulnerability.remediation,
          retestInstructions: vulnerability.retestGuidance,
        },
      });
    }
  }
}
