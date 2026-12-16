import { prisma } from '@paymentproof/database';
import { SecretBox } from '@paymentproof/security-utils';
import { randomUUID } from 'node:crypto';
import { audit } from '../../lib/audit';
import { config } from '../../config/env';
import { logger } from '../../lib/logger';
import { isLabHostAllowed } from '../../lib/network';
import type { ScanModule } from '../../lib/scan-modules';
import { runPublicScan } from '../public-scan/engine';
import { deduplicateFindings, runAdvancedApiAndGraphqlAssessment, type AdvancedApiGraphqlResult } from './api-graphql-engine';
import { runReadOnlyApiAuthorizationChecks } from './api-authz-live';
import { runDatabaseMetadataReview } from './database-metadata';
import { runSafeSqlInjectionAssessment } from './sql-injection';
import { runSafeReflectedXssAssessment } from './xss-reflection';
import { runSafeSsrfCallbackAssessment } from './ssrf-callback';
import { decryptApiAuthzConfig, decryptDbMetadataConfig } from './website-config';

type ModuleExecutionStatus = {
  module: string;
  label: string;
  status: 'CONFIGURATION_MISSING' | 'READY' | 'RUNNING' | 'COMPLETED' | 'NOT_VERIFIED' | 'ERROR' | 'NOT_TESTED' | 'FAILED';
  summary: string;
  findingCount: number;
};

function classifyFinding(finding: Record<string, unknown>): Record<string, unknown> {
  const severity = String(finding.severity ?? 'INFORMATIONAL').toUpperCase();
  const confidence = String(finding.confidence ?? 'MEDIUM').toUpperCase();
  const classification = severity === 'INFORMATIONAL'
    ? 'INFORMATIONAL'
    : confidence === 'HIGH'
      ? 'CONFIRMED'
      : 'POTENTIAL';
  return { ...finding, classification };
}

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
          !request.approvedModules?.some((module) => ['PASSIVE_WEBSITE_SCAN', 'SQL_INJECTION_SAFE', 'XSS_REFLECTION_SAFE', 'SSRF_CALLBACK_SAFE', 'API_SECURITY', 'DATABASE_METADATA'].includes(module))
        ) {
          throw new Error('The authorization approval is missing, expired, revoked, or does not include a supported verification module');
        }

        const securityConfig = await prisma.websiteSecurityConfig.findUnique({ where: { requestId: job.requestId } });
        const approvedScope = (securityConfig?.approvedScope as string[] | undefined) ?? request.approvedScope ?? [request.websiteHost];
        const approvedModules = new Set(request.approvedModules ?? []);
        const moduleStatuses: ModuleExecutionStatus[] = [];
        const summaries: string[] = [];
        const scopeNotes: string[] = [];
        const tested: Array<Record<string, string | number>> = [];
        const callbackIds: string[] = [];
        const rawFindings: Array<Record<string, unknown>> = [];
        const discoveredApiSet = new Set<string>();
        let passiveModules: ScanModule[] | undefined;
        let apiGraphqlAssessment: Omit<AdvancedApiGraphqlResult, 'findings'> | undefined;
        let testedParameters = 0;
        let requestsSent = 0;

        // 1. Passive Website Scan
        if (approvedModules.has('PASSIVE_WEBSITE_SCAN')) {
          try {
            const passive = await runPublicScan(request.websiteUrl, { maxPages: 12, maxDepth: 2, allowedHostPatterns: approvedScope });
            passiveModules = passive.modules;
            for (const mod of passive.modules) {
              const data = mod.data as { apiDiscovery?: Array<{ endpoint?: unknown }>; discoveredApiRoutes?: unknown[] } | undefined;
              if (Array.isArray(data?.apiDiscovery)) {
                for (const ep of data.apiDiscovery) {
                  if (typeof ep?.endpoint === 'string' && ep.endpoint.startsWith('/')) discoveredApiSet.add(ep.endpoint.split('?')[0]!);
                }
              }
              if (Array.isArray(data?.discoveredApiRoutes)) {
                for (const r of data.discoveredApiRoutes) {
                  if (typeof r === 'string' && r.startsWith('/')) discoveredApiSet.add(r.split('?')[0]!);
                }
              }
            }
            const passiveFindings = passive.modules.flatMap((m) => m.findings.map((f) => ({
              code: f.code,
              title: f.title,
              severity: f.severity,
              confidence: f.confidence.toUpperCase() === 'HIGH' ? 'HIGH' : f.confidence.toUpperCase() === 'LOW' ? 'LOW' : 'MEDIUM',
              description: f.description,
              recommendation: f.recommendation,
              evidence: { module: m.module, ...(f.evidence ?? {}) },
            })));
            rawFindings.push(...passiveFindings);
            summaries.push(`Passive scan score ${passive.overallRiskScore}/100 (${passiveFindings.length} observation(s))`);
            scopeNotes.push('Passive read-only HTTP/TLS/header/source observation completed within approved scope.');
            moduleStatuses.push({
              module: 'PASSIVE_WEBSITE_SCAN',
              label: 'Passive Website Scan',
              status: 'COMPLETED',
              summary: `Overall posture ${passive.overallRiskScore}/100 with ${passiveFindings.length} observation(s).`,
              findingCount: passiveFindings.length,
            });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'Passive scan failed';
            moduleStatuses.push({ module: 'PASSIVE_WEBSITE_SCAN', label: 'Passive Website Scan', status: 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'PASSIVE_WEBSITE_SCAN', label: 'Passive Website Scan', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        // 1b. Automated REST API & GraphQL Discovery + Unauthenticated/Bounded Security Engine
        try {
          const apiPolicy = {
            allowedHostPatterns: approvedScope,
            allowPrivateNetworks: isLabHostAllowed(new URL(request.websiteUrl).hostname),
          };
          const apiGraphql = await runAdvancedApiAndGraphqlAssessment({
            targetUrl: request.websiteUrl,
            policy: apiPolicy,
            passiveModules,
          });
          for (const inv of apiGraphql.inventory) discoveredApiSet.add(inv.endpoint);
          rawFindings.push(...apiGraphql.findings);
          requestsSent += apiGraphql.requestsSent;
          summaries.push(
            `API/GraphQL discovery: ${apiGraphql.discoveryStats.restEndpoints} REST, ${apiGraphql.discoveryStats.graphqlEndpoints} GraphQL, ${apiGraphql.discoveryStats.openApiSpecsFound} OpenAPI spec(s)`,
          );
          scopeNotes.push(apiGraphql.coverageNote);
          const { findings: _apiFindings, ...apiMeta } = apiGraphql;
          apiGraphqlAssessment = apiMeta;
          moduleStatuses.push({
            module: 'API_GRAPHQL_DISCOVERY_AND_AUDIT',
            label: 'Automated REST API & GraphQL Security',
            status: 'COMPLETED',
            summary: `${apiGraphql.discoveryStats.totalEndpoints} endpoint(s) inventoried (${apiGraphql.discoveryStats.graphqlEndpoints} GraphQL, ${apiGraphql.discoveryStats.openApiSpecsFound} OpenAPI), ${apiGraphql.findings.length} finding(s).`,
            findingCount: apiGraphql.findings.length,
          });
        } catch (err) {
          const msg = err instanceof Error ? err.message.slice(0, 240) : 'Automated API/GraphQL assessment failed';
          moduleStatuses.push({
            module: 'API_GRAPHQL_DISCOVERY_AND_AUDIT',
            label: 'Automated REST API & GraphQL Security',
            status: 'ERROR',
            summary: msg,
            findingCount: 0,
          });
        }

        // 2. SQL Injection Testing
        if (approvedModules.has('SQL_INJECTION_SAFE')) {
          try {
            const sqli = await runSafeSqlInjectionAssessment(request.websiteUrl, approvedScope);
            rawFindings.push(...sqli.findings);
            summaries.push(sqli.summary);
            scopeNotes.push(sqli.scopeNote);
            testedParameters += sqli.testedParameters;
            requestsSent += sqli.requestsSent;
            tested.push(...sqli.tested);
            moduleStatuses.push({ module: 'SQL_INJECTION_SAFE', label: 'SQL Injection Testing', status: 'COMPLETED', summary: sqli.summary, findingCount: sqli.findings.length });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'SQL injection checks failed';
            moduleStatuses.push({ module: 'SQL_INJECTION_SAFE', label: 'SQL Injection Testing', status: 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'SQL_INJECTION_SAFE', label: 'SQL Injection Testing', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        // 3. Reflected XSS Testing
        if (approvedModules.has('XSS_REFLECTION_SAFE')) {
          try {
            const xss = await runSafeReflectedXssAssessment(request.websiteUrl, approvedScope);
            rawFindings.push(...xss.findings);
            summaries.push(xss.summary);
            scopeNotes.push(xss.scopeNote);
            testedParameters += xss.testedParameters;
            requestsSent += xss.requestsSent;
            tested.push(...xss.tested);
            moduleStatuses.push({ module: 'XSS_REFLECTION_SAFE', label: 'Reflected XSS Testing', status: 'COMPLETED', summary: xss.summary, findingCount: xss.findings.length });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'Reflected XSS checks failed';
            moduleStatuses.push({ module: 'XSS_REFLECTION_SAFE', label: 'Reflected XSS Testing', status: 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'XSS_REFLECTION_SAFE', label: 'Reflected XSS Testing', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        // 4. SSRF Callback Verification
        if (approvedModules.has('SSRF_CALLBACK_SAFE')) {
          const callbackBaseUrl = config().SSRF_CALLBACK_BASE_URL;
          if (!callbackBaseUrl) {
            moduleStatuses.push({
              module: 'SSRF_CALLBACK_SAFE',
              label: 'SSRF Callback Verification',
              status: 'CONFIGURATION_MISSING',
              summary: 'SSRF_CALLBACK_BASE_URL is not configured in environment variables.',
              findingCount: 0,
            });
          } else {
            try {
              const ssrf = await runSafeSsrfCallbackAssessment(request.websiteUrl, approvedScope, callbackBaseUrl, job.organizationId, job.requestId);
              rawFindings.push(...ssrf.findings);
              summaries.push(ssrf.summary);
              scopeNotes.push(ssrf.scopeNote);
              testedParameters += ssrf.testedParameters;
              requestsSent += ssrf.requestsSent;
              tested.push(...ssrf.tested);
              if (ssrf.callbackId) callbackIds.push(ssrf.callbackId);
              moduleStatuses.push({
                module: 'SSRF_CALLBACK_SAFE',
                label: 'SSRF Callback Verification',
                status: ssrf.callbackReceived ? 'COMPLETED' : 'NOT_VERIFIED',
                summary: ssrf.summary,
                findingCount: ssrf.findings.length,
              });
            } catch (err) {
              const msg = err instanceof Error ? err.message.slice(0, 240) : 'SSRF callback check failed';
              moduleStatuses.push({ module: 'SSRF_CALLBACK_SAFE', label: 'SSRF Callback Verification', status: 'ERROR', summary: msg, findingCount: 0 });
            }
          }
        } else {
          moduleStatuses.push({ module: 'SSRF_CALLBACK_SAFE', label: 'SSRF Callback Verification', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        // 5. API Authentication / IDOR Review
        if (approvedModules.has('API_SECURITY')) {
          if (!securityConfig?.apiAuthzConfigured || !securityConfig.apiAuthzConfigEnc) {
            moduleStatuses.push({
              module: 'API_SECURITY',
              label: 'API Authentication / IDOR Review',
              status: 'CONFIGURATION_MISSING',
              summary: 'Admin-configured test accounts and bearer tokens are missing.',
              findingCount: 0,
            });
          } else {
            try {
              const apiCfg = decryptApiAuthzConfig(job.requestId, securityConfig.apiAuthzConfigEnc);
              const discovered = [...discoveredApiSet];
              const autoAuthPath =
                discovered.find((p) => /\/(me|user|account|profile|session|auth)\b/i.test(p)) ??
                discovered[0] ??
                '';
              const autoResourcePath =
                discovered.find((p) => /\/(order|orders|record|records|item|items|invoice|invoices|payment|payments|cart|tenant|profile|account)\b/i.test(p)) ??
                discovered[Math.min(1, discovered.length - 1)] ??
                '';
              const unauthenticatedPath = apiCfg.unauthenticatedPath || autoAuthPath;
              const ownerResourcePath = apiCfg.ownerResourcePath || autoResourcePath;
              const crossTenantResourcePath = apiCfg.crossTenantResourcePath || autoResourcePath;

              if (!apiCfg.ownerBearerToken || !apiCfg.otherTenantBearerToken) {
                moduleStatuses.push({
                  module: 'API_SECURITY',
                  label: 'API Authentication / IDOR Review',
                  status: 'CONFIGURATION_MISSING',
                  summary: 'Two authorized test bearer tokens are required before running API checks.',
                  findingCount: 0,
                });
              } else if (!unauthenticatedPath || !ownerResourcePath || !crossTenantResourcePath) {
                moduleStatuses.push({
                  module: 'API_SECURITY',
                  label: 'API Authentication / IDOR Review',
                  status: 'CONFIGURATION_MISSING',
                  summary: 'No API endpoints were discovered automatically and no manual paths were provided. Enter API paths manually in Admin Security Configuration.',
                  findingCount: 0,
                });
              } else {
                const apiRes = await runReadOnlyApiAuthorizationChecks({
                  baseUrl: request.websiteUrl,
                  approvedScope,
                  unauthenticatedPath,
                  ownerResourcePath,
                  crossTenantResourcePath,
                  ownerBearerToken: apiCfg.ownerBearerToken,
                  otherTenantBearerToken: apiCfg.otherTenantBearerToken,
                });
                rawFindings.push(...apiRes.findings);
                summaries.push(apiRes.summary);
                scopeNotes.push(apiRes.scopeNote);
                testedParameters += apiRes.testedParameters;
                requestsSent += apiRes.requestsSent;
                tested.push(...apiRes.tested);
                moduleStatuses.push({ module: 'API_SECURITY', label: 'API Authentication / IDOR Review', status: 'COMPLETED', summary: apiRes.summary, findingCount: apiRes.findings.length });
              }
            } catch (err) {
              const msg = err instanceof Error ? err.message.slice(0, 240) : 'API authorization check failed';
              moduleStatuses.push({ module: 'API_SECURITY', label: 'API Authentication / IDOR Review', status: 'FAILED', summary: msg, findingCount: 0 });
            }
          }
        } else {
          moduleStatuses.push({ module: 'API_SECURITY', label: 'API Authentication / IDOR Review', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        // 6. PostgreSQL Metadata Security Review
        if (approvedModules.has('DATABASE_METADATA')) {
          let dbConn: { connectionString: string; timeoutMs: number } | null = null;
          if (securityConfig?.dbMetadataConfigured && securityConfig.dbMetadataConfigEnc) {
            const dec = decryptDbMetadataConfig(job.requestId, securityConfig.dbMetadataConfigEnc);
            dbConn = { connectionString: dec.connectionString, timeoutMs: dec.timeoutMs };
          } else {
            const integration = await prisma.integration.findFirst({ where: { organizationId: job.organizationId, type: 'DATABASE_METADATA_READONLY' } });
            if (integration) {
              const aad = `integration:${job.organizationId}:DATABASE_METADATA_READONLY`;
              const stored = JSON.parse(new SecretBox(config().DATA_ENCRYPTION_KEY).decrypt(integration.configEnc, aad)) as { connectionString: string };
              dbConn = { connectionString: stored.connectionString, timeoutMs: securityConfig?.dbConnectionTimeoutMs ?? 5000 };
            }
          }
          if (!dbConn) {
            moduleStatuses.push({
              module: 'DATABASE_METADATA',
              label: 'PostgreSQL Metadata Security Review',
              status: 'CONFIGURATION_MISSING',
              summary: 'Admin-configured read-only TLS PostgreSQL connector is missing.',
              findingCount: 0,
            });
          } else {
            try {
              const dbRes = await runDatabaseMetadataReview(dbConn.connectionString, dbConn.timeoutMs);
              rawFindings.push(...dbRes.findings);
              summaries.push(dbRes.summary);
              scopeNotes.push(dbRes.scopeNote);
              testedParameters += dbRes.tableCount;
              moduleStatuses.push({ module: 'DATABASE_METADATA', label: 'PostgreSQL Metadata Security Review', status: 'COMPLETED', summary: dbRes.summary, findingCount: dbRes.findings.length });
            } catch (err) {
              const msg = err instanceof Error ? err.message.slice(0, 240) : 'PostgreSQL metadata review failed';
              moduleStatuses.push({ module: 'DATABASE_METADATA', label: 'PostgreSQL Metadata Security Review', status: 'FAILED', summary: msg, findingCount: 0 });
            }
          }
        } else {
          moduleStatuses.push({ module: 'DATABASE_METADATA', label: 'PostgreSQL Metadata Security Review', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        const findings = deduplicateFindings(rawFindings.map(classifyFinding));
        let findingDelta: { new: string[]; persistent: string[]; resolved: string[] } | undefined;
        if (job.retestOfRunId) {
          const previousRuns = await prisma.$queryRawUnsafe<Array<{ results: unknown }>>(
            'SELECT "results" FROM "DeepScanRun" WHERE "id"=$1::uuid AND "organizationId"=$2::uuid LIMIT 1',
            job.retestOfRunId, job.organizationId,
          );
          const previousResults = previousRuns[0]?.results && typeof previousRuns[0].results === 'object'
            ? previousRuns[0].results as Record<string, unknown> : {};
          const previousFindings = Array.isArray(previousResults.findings) ? previousResults.findings : [];
          const previousCallbackIds = Array.isArray(previousResults.callbackIds)
            ? previousResults.callbackIds.filter((id): id is string => typeof id === 'string')
            : [];
          const previousConfirmedCallback = previousCallbackIds.length > 0
            ? await prisma.ssrfCallbackToken.count({ where: { id: { in: previousCallbackIds }, organizationId: job.organizationId, hitCount: { gt: 0 } } })
            : 0;
          const codes = (items: unknown[]) => items.map((item) => item && typeof item === 'object' && 'code' in item ? String((item as {code: unknown}).code) : 'UNKNOWN');
          const oldCodes = [...codes(previousFindings), ...(previousConfirmedCallback > 0 ? ['SSRF_CALLBACK_CONFIRMED'] : [])];
          const newCodes = codes(findings);
          findingDelta = {
            new: [...new Set(newCodes.filter((code) => !oldCodes.includes(code)))],
            persistent: [...new Set(newCodes.filter((code) => oldCodes.includes(code)))],
            resolved: [...new Set(oldCodes.filter((code) => !newCodes.includes(code)))],
          };
        }
        const results = {
          module: 'deep_security_assessment',
          summary: summaries.join('; ') || 'Security assessment orchestration completed.',
          scopeNote: scopeNotes.join(' ') || 'Only approved, configured modules within scope were executed.',
          testedParameters,
          requestsSent,
          tested,
          callbackIds,
          discoveredApiEndpoints: [...discoveredApiSet].slice(0, 30),
          ...(apiGraphqlAssessment ? { apiGraphqlAssessment } : {}),
          moduleStatuses,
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
