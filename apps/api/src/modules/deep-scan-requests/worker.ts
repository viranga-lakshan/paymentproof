import { prisma } from '@paymentproof/database';
import { randomUUID } from 'node:crypto';
import { audit } from '../../lib/audit';
import { config } from '../../config/env';
import { logger } from '../../lib/logger';
import { runSafeSqlInjectionAssessment } from './sql-injection';
import { runSafeReflectedXssAssessment } from './xss-reflection';
import { runSafeSsrfCallbackAssessment } from './ssrf-callback';

type ClaimedJob = { id: string; requestId: string; organizationId: string; leaseToken: string; retestOfRunId: string | null };
type ApprovedRequest = {
  websiteUrl: string;
  websiteHost: string;
  approvedScope: string[] | null;
  approvedModules: string[] | null;
  status: string;
  expiresAt: Date | null;
};

/**
 * PostgreSQL-backed worker for authorized deep-scan jobs.
 *
 * Claims use FOR UPDATE SKIP LOCKED, a short renewable lease and a fencing
 * token. Multiple API replicas can run this worker safely; expired leases are
 * reclaimed after a process crash. The scan itself remains bounded and
 * non-destructive, and the request's approval is re-checked at execution time.
 */
export function startDeepScanWorker(): () => Promise<void> {
  let stopped = false;
  let busy = false;
  let resolveStopped: (() => void) | undefined;

  const processNext = async () => {
    if (stopped || busy) return;
    busy = true;
    try {
      const leaseToken = randomUUID();
      const claimed = await prisma.$queryRawUnsafe<ClaimedJob[]>(
        `WITH candidate AS (
          SELECT "id"
          FROM "DeepScanRun"
          WHERE "status" = 'QUEUED'
             OR ("status" = 'RUNNING' AND "leaseExpiresAt" IS NOT NULL AND "leaseExpiresAt" < NOW())
             OR ("status" = 'RUNNING' AND "leaseExpiresAt" IS NULL AND "startedAt" < NOW() - INTERVAL '10 minutes')
          ORDER BY "startedAt" ASC
          FOR UPDATE SKIP LOCKED
          LIMIT 1
        )
        UPDATE "DeepScanRun" AS job
        SET "status" = 'RUNNING',
            "leaseExpiresAt" = NOW() + INTERVAL '2 minutes',
            "leaseToken" = $1::uuid,
            "startedAt" = CASE WHEN job."status" = 'QUEUED' THEN NOW() ELSE job."startedAt" END,
            "error" = NULL
        FROM candidate
        WHERE job."id" = candidate."id"
        RETURNING job."id", job."requestId", job."organizationId", job."leaseToken", job."retestOfRunId"`,
        leaseToken,
      );
      const job = claimed[0];
      if (!job) return;

      const heartbeat = setInterval(() => {
        void prisma.$executeRawUnsafe(
          `UPDATE "DeepScanRun"
           SET "leaseExpiresAt" = NOW() + INTERVAL '2 minutes'
           WHERE "id" = $1::uuid AND "status" = 'RUNNING' AND "leaseToken" = $2::uuid`,
          job.id,
          leaseToken,
        ).catch((error) => logger.error({ err: error, runId: job.id }, 'deep scan worker heartbeat failed'));
      }, 30_000);
      heartbeat.unref?.();

      try {
        const requests = await prisma.$queryRawUnsafe<ApprovedRequest[]>(
          `SELECT "websiteUrl", "websiteHost", "approvedScope", "approvedModules", "status", "expiresAt"
           FROM "DeepScanRequest"
           WHERE "id" = $1::uuid AND "organizationId" = $2::uuid
           LIMIT 1`,
          job.requestId,
          job.organizationId,
        );
        const request = requests[0];
        if (
          !request ||
          request.status !== 'APPROVED' ||
          !request.expiresAt ||
          request.expiresAt <= new Date() ||
          !request.approvedModules?.some((module) => ['SQL_INJECTION_SAFE', 'XSS_REFLECTION_SAFE', 'SSRF_CALLBACK_SAFE'].includes(module))
        ) {
          throw new Error('The authorization approval is missing, expired, revoked, or does not include a supported active verification module');
        }

        const approvedScope = request.approvedScope ?? [request.websiteHost];
        const moduleResults: Array<Awaited<ReturnType<typeof runSafeSqlInjectionAssessment>> | Awaited<ReturnType<typeof runSafeReflectedXssAssessment>> | Awaited<ReturnType<typeof runSafeSsrfCallbackAssessment>>> = [];
        if (request.approvedModules.includes('SQL_INJECTION_SAFE')) {
          moduleResults.push(await runSafeSqlInjectionAssessment(request.websiteUrl, approvedScope));
        }
        if (request.approvedModules.includes('XSS_REFLECTION_SAFE')) {
          moduleResults.push(await runSafeReflectedXssAssessment(request.websiteUrl, approvedScope));
        }
        if (request.approvedModules.includes('SSRF_CALLBACK_SAFE')) {
          const callbackBaseUrl = config().SSRF_CALLBACK_BASE_URL;
          if (!callbackBaseUrl) throw new Error('SSRF_CALLBACK_BASE_URL is not configured; the approved SSRF callback module cannot run');
          moduleResults.push(await runSafeSsrfCallbackAssessment(
            request.websiteUrl, approvedScope, callbackBaseUrl, job.organizationId, job.requestId,
          ));
        }
        const findings = moduleResults.flatMap((result) => result.findings);
        let findingDelta: { new: string[]; persistent: string[]; resolved: string[] } | undefined;
        if (job.retestOfRunId) {
          const previousRuns = await prisma.$queryRawUnsafe<Array<{ results: unknown }>>(
            'SELECT "results" FROM "DeepScanRun" WHERE "id"=$1::uuid AND "organizationId"=$2::uuid LIMIT 1',
            job.retestOfRunId, job.organizationId,
          );
          const previousResults = previousRuns[0]?.results && typeof previousRuns[0].results === 'object'
            ? previousRuns[0].results as Record<string, unknown> : {};
          const previousFindings = Array.isArray(previousResults.findings) ? previousResults.findings : [];
          const codes = (items: unknown[]) => items.map((item) => item && typeof item === 'object' && 'code' in item ? String((item as {code: unknown}).code) : 'UNKNOWN');
          const oldCodes = codes(previousFindings);
          const newCodes = codes(findings);
          findingDelta = {
            new: [...new Set(newCodes.filter((code) => !oldCodes.includes(code)))],
            persistent: [...new Set(newCodes.filter((code) => oldCodes.includes(code)))],
            resolved: [...new Set(oldCodes.filter((code) => !newCodes.includes(code)))],
          };
        }
        const results = {
          module: 'deep_security_assessment',
          summary: moduleResults.map((result) => result.summary).join('; '),
          scopeNote: moduleResults.map((result) => result.scopeNote).join(' '),
          testedParameters: moduleResults.reduce((sum, result) => sum + result.testedParameters, 0),
          requestsSent: moduleResults.reduce((sum, result) => sum + result.requestsSent, 0),
          tested: moduleResults.flatMap((result) => result.tested),
          callbackIds: moduleResults.flatMap((result) => 'callbackId' in result ? [result.callbackId] : []),
          findings,
          ...(findingDelta ? { findingDelta } : {}),
        };
        const completed = await prisma.$executeRawUnsafe(
          `UPDATE "DeepScanRun"
           SET "status" = 'COMPLETED', "results" = $1::jsonb,
               "completedAt" = NOW(), "leaseExpiresAt" = NULL, "leaseToken" = NULL
           WHERE "id" = $2::uuid AND "status" = 'RUNNING' AND "leaseToken" = $3::uuid`,
          JSON.stringify(results),
          job.id,
          leaseToken,
        );
        if (completed === 1) {
          await audit(null, {
            action: 'deepscan.run.completed',
            entityType: 'DeepScanRun',
            entityId: job.id,
            organizationId: job.organizationId,
            metadata: { requestId: job.requestId, testedParameters: results.testedParameters, findingCount: results.findings.length },
          });
        }
      } catch (error) {
        const message = error instanceof Error ? error.message.slice(0, 500) : 'Deep scan failed';
        const failed = await prisma.$executeRawUnsafe(
          `UPDATE "DeepScanRun"
           SET "status" = 'FAILED', "error" = $1,
               "completedAt" = NOW(), "leaseExpiresAt" = NULL, "leaseToken" = NULL
           WHERE "id" = $2::uuid AND "status" = 'RUNNING' AND "leaseToken" = $3::uuid`,
          message,
          job.id,
          leaseToken,
        );
        if (failed === 1) {
          await audit(null, {
            action: 'deepscan.run.failed',
            entityType: 'DeepScanRun',
            entityId: job.id,
            organizationId: job.organizationId,
            metadata: { requestId: job.requestId, reason: message },
          });
        }
        logger.error({ err: error, runId: job.id }, 'deep scan execution failed');
      } finally {
        clearInterval(heartbeat);
      }
    } catch (error) {
      logger.error({ err: error }, 'deep scan queue polling failed');
    } finally {
      busy = false;
      if (stopped) resolveStopped?.();
    }
  };

  const poller = setInterval(() => void processNext(), 1_000);
  poller.unref?.();
  void processNext();

  return () => {
    stopped = true;
    clearInterval(poller);
    if (!busy) return Promise.resolve();
    return new Promise<void>((resolve) => { resolveStopped = resolve; });
  };
}
