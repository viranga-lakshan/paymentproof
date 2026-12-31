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
import { isLikelyApiEndpoint, selectApiAuthzPaths } from './api-endpoint-selector';
import { IMPLEMENTED_DEEP_SCAN_MODULES } from './module-tags';
import { enumerateTokenCapabilities, runReadOnlyApiAuthorizationChecks, type TokenCapabilityEntry } from './api-authz-live';
import { runAutomatedBrowserAssessment, type BrowserAssessmentResult } from './browser-engine';
import { runDatabaseMetadataReview } from './database-metadata';
import { runProductionPaymentSecurityAssessment, type PaymentSecurityAssessmentResult } from './payment-security-engine';
import { buildReportSummary, enrichFinding } from './report-model';
import { effectiveRunMode } from './run-mode';
import { generateExecutiveNarrative } from './report-narrative';
import { runSafeSqlInjectionAssessment } from './sql-injection';
import { runSafeReflectedXssAssessment } from './xss-reflection';
import { runSafeSsrfCallbackAssessment } from './ssrf-callback';
import { runSafeCsrfAssessment } from './csrf-active';
import { runSafeOpenRedirectAssessment } from './open-redirect-active';
import { runSafeInjectionProbesAssessment } from './injection-probes';
import { runSafeXxeAssessment } from './xxe-probe';
import { runSafeFileUploadAssessment } from './file-upload-probe';
import { runMutatingAuthorizationChecks } from './mutating-authz-tests';
import { runPasswordResetChecks } from './password-reset-checks';
import { runWebhookSecurityTests } from './webhook-security-tests';
import { runCouponAbuseTest } from './coupon-abuse-test';
import { runRefundAbuseTest } from './refund-abuse-test';
import { runWorkflowBypassTest } from './workflow-bypass-test';
import { runRaceConditionTests } from './race-condition-tests';
import { runGraphqlAuthorizationChecks } from './graphql-authz-tests';
import { runApiRateLimitProbe } from './api-rate-limit-probe';
import { runSriCheck } from './sri-check';
import { runScriptChangeMonitor, type ScriptBaselineEntry } from './script-change-monitor';
import { runDependencyCveCheck } from './dependency-cve-check';
import { runTechFingerprint } from './tech-fingerprint';
import { runSubdomainEnum } from './subdomain-enum';
import { runStoredXssAssessment } from './stored-xss';
import { runClickjackingActiveCheck } from './clickjacking-active';
import { decryptApiAuthzConfig, decryptDbMetadataConfig, encryptApiAuthzConfig, maskSecret, type ApiAuthzStoredConfig } from './website-config';
import { ensureLoginShape, refreshSessionLoginCredentials } from './session-login';

type ModuleExecutionStatus = {
  module: string;
  label: string;
  status: 'CONFIGURATION_MISSING' | 'READY' | 'RUNNING' | 'COMPLETED' | 'PARTIALLY_COMPLETED' | 'BLOCKED' | 'NOT_VERIFIED' | 'ERROR' | 'NOT_TESTED' | 'FAILED';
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
          !request.approvedModules?.some((module) => [...IMPLEMENTED_DEEP_SCAN_MODULES].includes(module))
        ) {
          throw new Error('The authorization approval is missing, expired, revoked, or does not include a supported verification module');
        }

        const securityConfig = await prisma.websiteSecurityConfig.findUnique({ where: { requestId: job.requestId } });
        const approvedScope = (securityConfig?.approvedScope as string[] | undefined) ?? request.approvedScope ?? [request.websiteHost];
        const approvedModules = new Set(request.approvedModules ?? []);
        let decryptedApiConfig: ApiAuthzStoredConfig | null = null;
        if (securityConfig?.apiAuthzConfigured && securityConfig.apiAuthzConfigEnc) {
          try {
            decryptedApiConfig = decryptApiAuthzConfig(job.requestId, securityConfig.apiAuthzConfigEnc);
          } catch {
            decryptedApiConfig = null;
          }
        }
        // Auto sign-in for SESSION_LOGIN sites: fetch a fresh token for each
        // configured test account before using it anywhere in this scan, so a
        // token manually pasted earlier never goes stale. Any site works here —
        // the login shape is read from the admin-configured credentials, not
        // assumed by this code.
        if (decryptedApiConfig) {
          try {
            const shaped = await ensureLoginShape({ baseUrl: request.websiteUrl, approvedScope, authConfig: decryptedApiConfig });
            if (shaped.changed) {
              decryptedApiConfig = shaped.config;
              await prisma.websiteSecurityConfig.update({
                where: { requestId: job.requestId },
                data: { apiAuthzConfigEnc: encryptApiAuthzConfig(job.requestId, shaped.config) },
              });
            }
            const refreshed = await refreshSessionLoginCredentials({
              baseUrl: request.websiteUrl,
              approvedScope,
              authConfig: decryptedApiConfig,
            });
            if (refreshed.changed) {
              decryptedApiConfig = refreshed.config;
              await prisma.websiteSecurityConfig.update({
                where: { requestId: job.requestId },
                data: { apiAuthzConfigEnc: encryptApiAuthzConfig(job.requestId, refreshed.config) },
              });
            }
          } catch {
            /* auto-login is best-effort; the scan proceeds with whatever token was already saved */
          }
        }
        const moduleStatuses: ModuleExecutionStatus[] = [];
        const summaries: string[] = [];
        const scopeNotes: string[] = [];
        const tested: Array<Record<string, string | number>> = [];
        const callbackIds: string[] = [];
        const rawFindings: Array<Record<string, unknown>> = [];
        const discoveredApiSet = new Set<string>();
        let passiveModules: ScanModule[] | undefined;
        let scriptBaseline: ScriptBaselineEntry[] | undefined;
        let browserAssessment: BrowserAssessmentResult | undefined;
        let apiGraphqlAssessment: Omit<AdvancedApiGraphqlResult, 'findings'> | undefined;
        let paymentAssessment: Omit<PaymentSecurityAssessmentResult, 'findings'> | undefined;
        let apiCheckTested: Array<{ check: string; path: string; status: number }> = [];
        let tokenCapabilities: TokenCapabilityEntry[] = [];
        let apiCheckHasHtmlFallback = false;
        let apiClaimsMeta: { accountAExpired?: boolean; accountBExpired?: boolean; distinctIdentities?: boolean } = {};
        let testedParameters = 0;
        let requestsSent = 0;

        type ProgressStageStatus = 'PENDING' | 'RUNNING' | 'COMPLETED' | 'PARTIALLY_COMPLETED' | 'BLOCKED' | 'NOT_TESTED' | 'FAILED';
        const liveProgress: Array<{ stage: string; label: string; status: ProgressStageStatus }> = [
          { stage: 'browser_init', label: 'Browser initialization & auth', status: 'PENDING' },
          { stage: 'website_discovery', label: 'Website discovery & page inspection', status: 'PENDING' },
          { stage: 'network_capture', label: 'Network capture & API discovery', status: 'PENDING' },
          { stage: 'api_assessment', label: 'REST API & GraphQL assessment', status: 'PENDING' },
          { stage: 'payment_assessment', label: 'Payment & checkout assessment', status: 'PENDING' },
          { stage: 'evidence_report', label: 'Evidence processing & report', status: 'PENDING' },
          { stage: 'cleanup', label: 'Browser & session cleanup', status: 'PENDING' },
        ];
        const flushProgress = async (stage: string, status: ProgressStageStatus) => {
          const item = liveProgress.find((s) => s.stage === stage);
          if (item) item.status = status;
          await prisma.$executeRawUnsafe(
            `UPDATE "DeepScanRun" SET "results" = $1::jsonb WHERE "id" = $2::uuid AND "status" = 'RUNNING' AND "leaseToken" = $3::uuid`,
            JSON.stringify({ liveProgress }),
            job.id,
            leaseToken,
          ).catch(() => undefined);
        };

        // 0. Isolated Playwright Browser Assessment (Initialization, Auth, Hydration, Network Capture)
        await flushProgress('browser_init', 'RUNNING');
        try {
          const allowPrivate = isLabHostAllowed(new URL(request.websiteUrl).hostname);
          browserAssessment = await runAutomatedBrowserAssessment({
            targetUrl: request.websiteUrl,
            approvedScope,
            allowPrivateNetworks: allowPrivate,
            authConfig: decryptedApiConfig,
            maxPages: 8,
            timeoutMs: 25_000,
            domXssProbe: approvedModules.has('DOM_XSS_BROWSER'),
          });
          for (const ep of browserAssessment.discoveredApiEndpoints) {
            if (isLikelyApiEndpoint(ep)) discoveredApiSet.add(ep);
          }
          for (const gq of browserAssessment.graphqlEndpoints) {
            if (isLikelyApiEndpoint(gq)) discoveredApiSet.add(gq);
          }
          rawFindings.push(...browserAssessment.findings);
          summaries.push(browserAssessment.summary);
          await flushProgress('browser_init', browserAssessment.authStatus === 'MANUAL_INTERVENTION_REQUIRED' ? 'PARTIALLY_COMPLETED' : 'COMPLETED');
          await flushProgress('network_capture', browserAssessment.status === 'FAILED' ? 'FAILED' : 'COMPLETED');
          await flushProgress('cleanup', browserAssessment.cleanupCompleted ? 'COMPLETED' : 'FAILED');
          moduleStatuses.push({
            module: 'BROWSER_AUTOMATION_SAFE',
            label: 'Automated Browser & Network Capture',
            status: browserAssessment.status === 'FAILED' ? 'ERROR' : 'COMPLETED',
            summary: browserAssessment.summary,
            findingCount: browserAssessment.findings.length,
          });
        } catch (err) {
          const msg = err instanceof Error ? err.message.slice(0, 240) : 'Browser assessment failed';
          await flushProgress('browser_init', 'FAILED');
          await flushProgress('cleanup', 'COMPLETED');
          moduleStatuses.push({
            module: 'BROWSER_AUTOMATION_SAFE',
            label: 'Automated Browser & Network Capture',
            status: 'ERROR',
            summary: msg,
            findingCount: 0,
          });
        }

        // 1. Passive Website Scan
        await flushProgress('website_discovery', 'RUNNING');
        if (approvedModules.has('PASSIVE_WEBSITE_SCAN')) {
          try {
            const passive = await runPublicScan(request.websiteUrl, { maxPages: 100, maxDepth: 3, allowedHostPatterns: approvedScope });
            passiveModules = passive.modules;
            for (const mod of passive.modules) {
              const data = mod.data as { apiDiscovery?: Array<{ endpoint?: unknown }>; discoveredApiRoutes?: unknown[] } | undefined;
              if (Array.isArray(data?.apiDiscovery)) {
                for (const ep of data.apiDiscovery) {
                  if (typeof ep?.endpoint === 'string') {
                    const clean = ep.endpoint.split('?')[0]!;
                    if (isLikelyApiEndpoint(clean)) discoveredApiSet.add(clean);
                  }
                }
              }
              if (Array.isArray(data?.discoveredApiRoutes)) {
                for (const r of data.discoveredApiRoutes) {
                  if (typeof r === 'string') {
                    const clean = r.split('?')[0]!;
                    if (isLikelyApiEndpoint(clean)) discoveredApiSet.add(clean);
                  }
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
        await flushProgress('website_discovery', 'COMPLETED');
        await flushProgress('api_assessment', 'RUNNING');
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
          for (const inv of apiGraphql.inventory) {
            if (isLikelyApiEndpoint(inv.endpoint)) discoveredApiSet.add(inv.endpoint);
          }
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

        // 1b2. Bounded API rate-limit probe: fixed-size GET burst against at
        // most 2 discovered endpoints, observing 429/Retry-After behavior.
        // Never a load test; a backoff pause follows every probed endpoint.
        if (approvedModules.has('API_RATE_LIMIT_PROBE_SAFE')) {
          try {
            const rateLimitPolicy = {
              allowedHostPatterns: approvedScope,
              allowPrivateNetworks: isLabHostAllowed(new URL(request.websiteUrl).hostname),
            };
            const rateLimitRes = await runApiRateLimitProbe({
              targetUrl: request.websiteUrl,
              policy: rateLimitPolicy,
              candidateEndpoints: [...discoveredApiSet],
            });
            rawFindings.push(...rateLimitRes.findings);
            summaries.push(rateLimitRes.summary);
            scopeNotes.push(rateLimitRes.scopeNote);
            requestsSent += rateLimitRes.requestsSent;
            moduleStatuses.push({
              module: 'API_RATE_LIMIT_PROBE_SAFE',
              label: 'API Rate-Limit Probe',
              status: rateLimitRes.tested.length > 0 ? 'COMPLETED' : 'NOT_TESTED',
              summary: rateLimitRes.summary,
              findingCount: rateLimitRes.findings.length,
            });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'API rate-limit probe failed';
            moduleStatuses.push({ module: 'API_RATE_LIMIT_PROBE_SAFE', label: 'API Rate-Limit Probe', status: 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'API_RATE_LIMIT_PROBE_SAFE', label: 'API Rate-Limit Probe', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        // 1c. Payment & Price Integrity Assessment (production-safe payment/checkout
        // security engine) — gated behind the approved modules list, same as every
        // other optional check (SQL injection, XSS, SSRF, API security, DB metadata).
        await flushProgress('api_assessment', 'COMPLETED');
        await flushProgress('payment_assessment', 'RUNNING');
        if (!approvedModules.has('PAYMENT_PRICE_INTEGRITY')) {
          moduleStatuses.push({
            module: 'PAYMENT_SECURITY_PRODUCTION',
            label: 'Payment & Price Integrity Assessment',
            status: 'NOT_TESTED',
            summary: 'Not enabled in approved scope (Payment & Price Integrity tag not selected).',
            findingCount: 0,
          });
        } else try {
          const paymentPolicy = {
            allowedHostPatterns: approvedScope,
            allowPrivateNetworks: isLabHostAllowed(new URL(request.websiteUrl).hostname),
          };
          const paymentRes = await runProductionPaymentSecurityAssessment({
            scanId: job.id,
            targetUrl: request.websiteUrl,
            policy: paymentPolicy,
            passiveModules,
            discoveredEndpoints: [...discoveredApiSet],
            browserProviders: browserAssessment?.paymentProvidersDetected,
            authConfig: decryptedApiConfig,
            harEvidence: browserAssessment?.sanitizedHar,
            // Active cart tampering only ever runs when BOTH this admin-set
            // confirmation column is true AND the separate
            // PAYMENT_ACTIVE_TAMPERING module tag was itself approved.
            activeTamperingAuthorized: Boolean(securityConfig?.activeTamperingAuthorized) && approvedModules.has('PAYMENT_ACTIVE_TAMPERING'),
          });
          rawFindings.push(...paymentRes.findings);
          requestsSent += paymentRes.requestsSent;
          summaries.push(paymentRes.summary);
          scopeNotes.push(paymentRes.limitationsNote);
          const { findings: _payFindings, ...paymentMeta } = paymentRes;
          paymentAssessment = paymentMeta;
          moduleStatuses.push({
            module: 'PAYMENT_SECURITY_PRODUCTION',
            label: 'Payment & Price Integrity Assessment',
            status: paymentRes.circuitBreakerTripped ? 'ERROR' : 'COMPLETED',
            summary: paymentRes.summary,
            findingCount: paymentRes.findings.length,
          });
        } catch (err) {
          const msg = err instanceof Error ? err.message.slice(0, 240) : 'Payment & Price Integrity assessment failed';
          moduleStatuses.push({
            module: 'PAYMENT_SECURITY_PRODUCTION',
            label: 'Payment & Price Integrity Assessment',
            status: 'ERROR',
            summary: msg,
            findingCount: 0,
          });
        }

        // 1d. Webhook signature/replay, coupon double-redemption, and
        // race-condition tests. All three are state-changing payment
        // business-logic probes, so they reuse the exact same two-flag
        // gating as active cart tampering: each only ever runs when BOTH its
        // own module tag AND the website's shared activeTamperingAuthorized
        // confirmation are present (same flag, same risk class).
        const paymentBusinessLogicAuthorized = Boolean(securityConfig?.activeTamperingAuthorized);
        if (approvedModules.has('PAYMENT_WEBHOOK_SECURITY_TESTS')) {
          try {
            const webhookRes = await runWebhookSecurityTests({
              baseUrl: request.websiteUrl,
              approvedScope,
              webhookEndpointPath: decryptedApiConfig?.webhookEndpointPath,
              webhookSignatureHeaderName: decryptedApiConfig?.webhookSignatureHeaderName,
              activeTamperingAuthorized: paymentBusinessLogicAuthorized,
            });
            rawFindings.push(...webhookRes.findings);
            summaries.push(webhookRes.summary);
            scopeNotes.push(webhookRes.scopeNote);
            requestsSent += webhookRes.requestsSent;
            moduleStatuses.push({
              module: 'PAYMENT_WEBHOOK_SECURITY_TESTS',
              label: 'Webhook Signature & Replay Tests',
              status: paymentBusinessLogicAuthorized ? 'COMPLETED' : 'NOT_TESTED',
              summary: webhookRes.summary,
              findingCount: webhookRes.findings.length,
            });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'Webhook security tests failed';
            const isGuardBlock = msg.includes('ProductionSafetyGuard blocked');
            moduleStatuses.push({ module: 'PAYMENT_WEBHOOK_SECURITY_TESTS', label: 'Webhook Signature & Replay Tests', status: isGuardBlock ? 'BLOCKED' : 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'PAYMENT_WEBHOOK_SECURITY_TESTS', label: 'Webhook Signature & Replay Tests', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        if (approvedModules.has('PAYMENT_COUPON_ABUSE_TEST')) {
          try {
            const couponRes = await runCouponAbuseTest({
              baseUrl: request.websiteUrl,
              approvedScope,
              couponApplyPath: decryptedApiConfig?.couponApplyPath,
              couponTestCode: decryptedApiConfig?.couponTestCode,
              couponCodeFieldName: decryptedApiConfig?.couponCodeFieldName,
              authConfig: decryptedApiConfig,
              activeTamperingAuthorized: paymentBusinessLogicAuthorized,
            });
            rawFindings.push(...couponRes.findings);
            summaries.push(couponRes.summary);
            scopeNotes.push(couponRes.scopeNote);
            requestsSent += couponRes.requestsSent;
            moduleStatuses.push({
              module: 'PAYMENT_COUPON_ABUSE_TEST',
              label: 'Coupon Double-Redemption Test',
              status: paymentBusinessLogicAuthorized ? 'COMPLETED' : 'NOT_TESTED',
              summary: couponRes.summary,
              findingCount: couponRes.findings.length,
            });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'Coupon abuse test failed';
            const isGuardBlock = msg.includes('ProductionSafetyGuard blocked');
            moduleStatuses.push({ module: 'PAYMENT_COUPON_ABUSE_TEST', label: 'Coupon Double-Redemption Test', status: isGuardBlock ? 'BLOCKED' : 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'PAYMENT_COUPON_ABUSE_TEST', label: 'Coupon Double-Redemption Test', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        if (approvedModules.has('PAYMENT_RACE_CONDITION_TEST')) {
          try {
            const raceRes = await runRaceConditionTests({
              baseUrl: request.websiteUrl,
              approvedScope,
              couponApplyPath: decryptedApiConfig?.couponApplyPath,
              couponTestCode: decryptedApiConfig?.couponTestCode,
              couponCodeFieldName: decryptedApiConfig?.couponCodeFieldName,
              authConfig: decryptedApiConfig,
              activeTamperingAuthorized: paymentBusinessLogicAuthorized,
            });
            rawFindings.push(...raceRes.findings);
            summaries.push(raceRes.summary);
            scopeNotes.push(raceRes.scopeNote);
            requestsSent += raceRes.requestsSent;
            moduleStatuses.push({
              module: 'PAYMENT_RACE_CONDITION_TEST',
              label: 'Coupon Race-Condition Test',
              status: paymentBusinessLogicAuthorized ? 'COMPLETED' : 'NOT_TESTED',
              summary: raceRes.summary,
              findingCount: raceRes.findings.length,
            });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'Race-condition test failed';
            const isGuardBlock = msg.includes('ProductionSafetyGuard blocked');
            moduleStatuses.push({ module: 'PAYMENT_RACE_CONDITION_TEST', label: 'Coupon Race-Condition Test', status: isGuardBlock ? 'BLOCKED' : 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'PAYMENT_RACE_CONDITION_TEST', label: 'Coupon Race-Condition Test', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        if (approvedModules.has('PAYMENT_REFUND_ABUSE_TEST')) {
          try {
            const refundRes = await runRefundAbuseTest({
              baseUrl: request.websiteUrl,
              approvedScope,
              refundRequestPath: decryptedApiConfig?.refundRequestPath,
              refundTestOrderReference: decryptedApiConfig?.refundTestOrderReference,
              refundOrderFieldName: decryptedApiConfig?.refundOrderFieldName,
              refundAmountFieldName: decryptedApiConfig?.refundAmountFieldName,
              refundOrderTotal: decryptedApiConfig?.refundOrderTotal,
              authConfig: decryptedApiConfig,
              activeTamperingAuthorized: paymentBusinessLogicAuthorized,
            });
            rawFindings.push(...refundRes.findings);
            summaries.push(refundRes.summary);
            scopeNotes.push(refundRes.scopeNote);
            requestsSent += refundRes.requestsSent;
            moduleStatuses.push({
              module: 'PAYMENT_REFUND_ABUSE_TEST',
              label: 'Refund-Logic Abuse Test',
              status: paymentBusinessLogicAuthorized ? 'COMPLETED' : 'NOT_TESTED',
              summary: refundRes.summary,
              findingCount: refundRes.findings.length,
            });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'Refund abuse test failed';
            const isGuardBlock = msg.includes('ProductionSafetyGuard blocked');
            moduleStatuses.push({ module: 'PAYMENT_REFUND_ABUSE_TEST', label: 'Refund-Logic Abuse Test', status: isGuardBlock ? 'BLOCKED' : 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'PAYMENT_REFUND_ABUSE_TEST', label: 'Refund-Logic Abuse Test', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        if (approvedModules.has('WORKFLOW_BYPASS_TEST')) {
          try {
            const workflowRes = await runWorkflowBypassTest({
              baseUrl: request.websiteUrl,
              approvedScope,
              workflowLaterStepPath: decryptedApiConfig?.workflowLaterStepPath,
              workflowLaterStepMethod: decryptedApiConfig?.workflowLaterStepMethod,
              workflowStepBodyTemplate: decryptedApiConfig?.workflowStepBodyTemplate,
              authConfig: decryptedApiConfig,
              activeTamperingAuthorized: paymentBusinessLogicAuthorized,
            });
            rawFindings.push(...workflowRes.findings);
            summaries.push(workflowRes.summary);
            scopeNotes.push(workflowRes.scopeNote);
            requestsSent += workflowRes.requestsSent;
            moduleStatuses.push({
              module: 'WORKFLOW_BYPASS_TEST',
              label: 'Workflow Step-Order Bypass Test',
              status: paymentBusinessLogicAuthorized ? 'COMPLETED' : 'NOT_TESTED',
              summary: workflowRes.summary,
              findingCount: workflowRes.findings.length,
            });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'Workflow bypass test failed';
            const isGuardBlock = msg.includes('ProductionSafetyGuard blocked');
            moduleStatuses.push({ module: 'WORKFLOW_BYPASS_TEST', label: 'Workflow Step-Order Bypass Test', status: isGuardBlock ? 'BLOCKED' : 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'WORKFLOW_BYPASS_TEST', label: 'Workflow Step-Order Bypass Test', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        // 2. SQL Injection Testing
        if (approvedModules.has('SQL_INJECTION_SAFE')) {
          try {
            const sqli = await runSafeSqlInjectionAssessment(request.websiteUrl, approvedScope, {
              postPath: decryptedApiConfig?.sqlInjectionPostPath,
              postField: decryptedApiConfig?.sqlInjectionPostField,
              authConfig: decryptedApiConfig,
            });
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

        // 4b. Active CSRF Token-Binding Verification
        if (approvedModules.has('CSRF_ACTIVE_SAFE')) {
          try {
            const csrf = await runSafeCsrfAssessment(request.websiteUrl, approvedScope);
            rawFindings.push(...csrf.findings);
            summaries.push(csrf.summary);
            scopeNotes.push(csrf.scopeNote);
            testedParameters += csrf.testedParameters;
            requestsSent += csrf.requestsSent;
            tested.push(...csrf.tested);
            moduleStatuses.push({ module: 'CSRF_ACTIVE_SAFE', label: 'Active CSRF Token-Binding Verification', status: 'COMPLETED', summary: csrf.summary, findingCount: csrf.findings.length });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'CSRF checks failed';
            moduleStatuses.push({ module: 'CSRF_ACTIVE_SAFE', label: 'Active CSRF Token-Binding Verification', status: 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'CSRF_ACTIVE_SAFE', label: 'Active CSRF Token-Binding Verification', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        // 4c. Active Open Redirect Confirmation
        if (approvedModules.has('OPEN_REDIRECT_ACTIVE_SAFE')) {
          try {
            const redirectRes = await runSafeOpenRedirectAssessment(request.websiteUrl, approvedScope);
            rawFindings.push(...redirectRes.findings);
            summaries.push(redirectRes.summary);
            scopeNotes.push(redirectRes.scopeNote);
            testedParameters += redirectRes.testedParameters;
            requestsSent += redirectRes.requestsSent;
            tested.push(...redirectRes.tested);
            moduleStatuses.push({ module: 'OPEN_REDIRECT_ACTIVE_SAFE', label: 'Active Open Redirect Confirmation', status: 'COMPLETED', summary: redirectRes.summary, findingCount: redirectRes.findings.length });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'Open redirect checks failed';
            moduleStatuses.push({ module: 'OPEN_REDIRECT_ACTIVE_SAFE', label: 'Active Open Redirect Confirmation', status: 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'OPEN_REDIRECT_ACTIVE_SAFE', label: 'Active Open Redirect Confirmation', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        // 4d. Template & Command Injection Probes
        if (approvedModules.has('INJECTION_PROBES_SAFE')) {
          try {
            const injectionRes = await runSafeInjectionProbesAssessment(request.websiteUrl, approvedScope);
            rawFindings.push(...injectionRes.findings);
            summaries.push(injectionRes.summary);
            scopeNotes.push(injectionRes.scopeNote);
            testedParameters += injectionRes.testedParameters;
            requestsSent += injectionRes.requestsSent;
            tested.push(...injectionRes.tested);
            moduleStatuses.push({ module: 'INJECTION_PROBES_SAFE', label: 'Template & Command Injection Probes', status: 'COMPLETED', summary: injectionRes.summary, findingCount: injectionRes.findings.length });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'Injection probes failed';
            moduleStatuses.push({ module: 'INJECTION_PROBES_SAFE', label: 'Template & Command Injection Probes', status: 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'INJECTION_PROBES_SAFE', label: 'Template & Command Injection Probes', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        // 4e. Out-of-Band XXE Verification
        if (approvedModules.has('XXE_PROBE_SAFE')) {
          const xxeCallbackBaseUrl = config().SSRF_CALLBACK_BASE_URL;
          if (!xxeCallbackBaseUrl) {
            moduleStatuses.push({
              module: 'XXE_PROBE_SAFE',
              label: 'Out-of-Band XXE Verification',
              status: 'CONFIGURATION_MISSING',
              summary: 'SSRF_CALLBACK_BASE_URL is not configured in environment variables.',
              findingCount: 0,
            });
          } else {
            try {
              const xxeRes = await runSafeXxeAssessment(
                request.websiteUrl,
                approvedScope,
                xxeCallbackBaseUrl,
                job.organizationId,
                job.requestId,
                [...discoveredApiSet],
              );
              rawFindings.push(...xxeRes.findings);
              summaries.push(xxeRes.summary);
              scopeNotes.push(xxeRes.scopeNote);
              testedParameters += xxeRes.testedParameters;
              requestsSent += xxeRes.requestsSent;
              tested.push(...xxeRes.tested);
              if (xxeRes.callbackId) callbackIds.push(xxeRes.callbackId);
              moduleStatuses.push({
                module: 'XXE_PROBE_SAFE',
                label: 'Out-of-Band XXE Verification',
                status: xxeRes.callbackReceived ? 'COMPLETED' : 'NOT_VERIFIED',
                summary: xxeRes.summary,
                findingCount: xxeRes.findings.length,
              });
            } catch (err) {
              const msg = err instanceof Error ? err.message.slice(0, 240) : 'XXE callback check failed';
              moduleStatuses.push({ module: 'XXE_PROBE_SAFE', label: 'Out-of-Band XXE Verification', status: 'ERROR', summary: msg, findingCount: 0 });
            }
          }
        } else {
          moduleStatuses.push({ module: 'XXE_PROBE_SAFE', label: 'Out-of-Band XXE Verification', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        // 4f. Insecure File Upload Probe
        if (approvedModules.has('FILE_UPLOAD_PROBE_SAFE')) {
          try {
            const uploadRes = await runSafeFileUploadAssessment(request.websiteUrl, approvedScope);
            rawFindings.push(...uploadRes.findings);
            summaries.push(uploadRes.summary);
            scopeNotes.push(uploadRes.scopeNote);
            testedParameters += uploadRes.testedParameters;
            requestsSent += uploadRes.requestsSent;
            tested.push(...uploadRes.tested);
            moduleStatuses.push({ module: 'FILE_UPLOAD_PROBE_SAFE', label: 'Insecure File Upload Probe', status: 'COMPLETED', summary: uploadRes.summary, findingCount: uploadRes.findings.length });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'File upload probe failed';
            moduleStatuses.push({ module: 'FILE_UPLOAD_PROBE_SAFE', label: 'Insecure File Upload Probe', status: 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'FILE_UPLOAD_PROBE_SAFE', label: 'Insecure File Upload Probe', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        // 4g. Subresource Integrity (SRI) Check
        if (approvedModules.has('SRI_CHECK_SAFE')) {
          try {
            const sriRes = await runSriCheck(request.websiteUrl, approvedScope);
            rawFindings.push(...sriRes.findings);
            summaries.push(sriRes.summary);
            scopeNotes.push(sriRes.scopeNote);
            testedParameters += sriRes.testedParameters;
            requestsSent += sriRes.requestsSent;
            tested.push(...sriRes.tested);
            moduleStatuses.push({ module: 'SRI_CHECK_SAFE', label: 'Subresource Integrity Check', status: 'COMPLETED', summary: sriRes.summary, findingCount: sriRes.findings.length });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'SRI check failed';
            moduleStatuses.push({ module: 'SRI_CHECK_SAFE', label: 'Subresource Integrity Check', status: 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'SRI_CHECK_SAFE', label: 'Subresource Integrity Check', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        // 4h. Magecart-Style Script-Change Monitoring
        if (approvedModules.has('SCRIPT_CHANGE_MONITOR_SAFE')) {
          try {
            const scriptRes = await runScriptChangeMonitor(request.websiteUrl, approvedScope, job.requestId, job.organizationId);
            rawFindings.push(...scriptRes.findings);
            summaries.push(scriptRes.summary);
            scopeNotes.push(scriptRes.scopeNote);
            testedParameters += scriptRes.testedParameters;
            requestsSent += scriptRes.requestsSent;
            tested.push(...scriptRes.tested);
            scriptBaseline = scriptRes.scriptBaseline;
            moduleStatuses.push({ module: 'SCRIPT_CHANGE_MONITOR_SAFE', label: 'Script-Change Monitoring', status: 'COMPLETED', summary: scriptRes.summary, findingCount: scriptRes.findings.length });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'Script-change monitoring failed';
            moduleStatuses.push({ module: 'SCRIPT_CHANGE_MONITOR_SAFE', label: 'Script-Change Monitoring', status: 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'SCRIPT_CHANGE_MONITOR_SAFE', label: 'Script-Change Monitoring', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        // 4i. Dependency / Known-CVE Matching
        if (approvedModules.has('DEPENDENCY_CVE_CHECK_SAFE')) {
          try {
            const cveRes = await runDependencyCveCheck(request.websiteUrl, approvedScope);
            rawFindings.push(...cveRes.findings);
            summaries.push(cveRes.summary);
            scopeNotes.push(cveRes.scopeNote);
            testedParameters += cveRes.testedParameters;
            requestsSent += cveRes.requestsSent;
            tested.push(...cveRes.tested);
            moduleStatuses.push({ module: 'DEPENDENCY_CVE_CHECK_SAFE', label: 'Dependency / Known-CVE Matching', status: 'COMPLETED', summary: cveRes.summary, findingCount: cveRes.findings.length });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'Dependency CVE check failed';
            moduleStatuses.push({ module: 'DEPENDENCY_CVE_CHECK_SAFE', label: 'Dependency / Known-CVE Matching', status: 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'DEPENDENCY_CVE_CHECK_SAFE', label: 'Dependency / Known-CVE Matching', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        // 4j. Passive Technology Fingerprinting
        if (approvedModules.has('TECH_FINGERPRINT_SAFE')) {
          try {
            const techRes = await runTechFingerprint(request.websiteUrl, approvedScope);
            rawFindings.push(...techRes.findings);
            summaries.push(techRes.summary);
            scopeNotes.push(techRes.scopeNote);
            testedParameters += techRes.testedParameters;
            requestsSent += techRes.requestsSent;
            tested.push(...techRes.tested);
            moduleStatuses.push({ module: 'TECH_FINGERPRINT_SAFE', label: 'Technology Fingerprinting', status: 'COMPLETED', summary: techRes.summary, findingCount: techRes.findings.length });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'Technology fingerprinting failed';
            moduleStatuses.push({ module: 'TECH_FINGERPRINT_SAFE', label: 'Technology Fingerprinting', status: 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'TECH_FINGERPRINT_SAFE', label: 'Technology Fingerprinting', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        // 4k. Passive Subdomain Enumeration (Certificate Transparency logs)
        if (approvedModules.has('SUBDOMAIN_ENUM_SAFE')) {
          try {
            const subRes = await runSubdomainEnum(request.websiteHost);
            rawFindings.push(...subRes.findings);
            summaries.push(subRes.summary);
            scopeNotes.push(subRes.scopeNote);
            testedParameters += subRes.testedParameters;
            requestsSent += subRes.requestsSent;
            tested.push(...subRes.tested);
            moduleStatuses.push({ module: 'SUBDOMAIN_ENUM_SAFE', label: 'Passive Subdomain Enumeration', status: 'COMPLETED', summary: subRes.summary, findingCount: subRes.findings.length });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'Subdomain enumeration failed';
            moduleStatuses.push({ module: 'SUBDOMAIN_ENUM_SAFE', label: 'Passive Subdomain Enumeration', status: 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'SUBDOMAIN_ENUM_SAFE', label: 'Passive Subdomain Enumeration', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        // 4l. Stored (persistent) XSS verification (SAFE_ACTIVE)
        if (approvedModules.has('STORED_XSS_SAFE')) {
          try {
            const storedXss = await runStoredXssAssessment({
              baseUrl: request.websiteUrl,
              approvedScope,
              submitPath: decryptedApiConfig?.storedXssSubmitPath,
              viewPath: decryptedApiConfig?.storedXssViewPath,
              fieldName: decryptedApiConfig?.storedXssFieldName,
              authConfig: decryptedApiConfig,
            });
            rawFindings.push(...storedXss.findings);
            summaries.push(storedXss.summary);
            scopeNotes.push(storedXss.scopeNote);
            testedParameters += storedXss.testedParameters;
            requestsSent += storedXss.requestsSent;
            tested.push(...(storedXss.tested as Array<Record<string, string | number>>));
            moduleStatuses.push({ module: 'STORED_XSS_SAFE', label: 'Stored XSS Verification', status: 'COMPLETED', summary: storedXss.summary, findingCount: storedXss.findings.length });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'Stored XSS test failed';
            const isGuardBlock = msg.includes('ProductionSafetyGuard blocked');
            moduleStatuses.push({ module: 'STORED_XSS_SAFE', label: 'Stored XSS Verification', status: isGuardBlock ? 'BLOCKED' : 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'STORED_XSS_SAFE', label: 'Stored XSS Verification', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
        }

        // 4m. Active clickjacking confirmation (SAFE_ACTIVE, browser-confirmed)
        if (approvedModules.has('CLICKJACKING_ACTIVE_SAFE')) {
          try {
            const clickjack = await runClickjackingActiveCheck({
              targetUrl: request.websiteUrl,
              approvedScope,
              allowPrivateNetworks: isLabHostAllowed(new URL(request.websiteUrl).hostname),
            });
            rawFindings.push(...clickjack.findings);
            summaries.push(clickjack.summary);
            scopeNotes.push(clickjack.scopeNote);
            requestsSent += clickjack.requestsSent;
            tested.push(...(clickjack.tested as Array<Record<string, string | number>>));
            moduleStatuses.push({
              module: 'CLICKJACKING_ACTIVE_SAFE',
              label: 'Active Clickjacking Confirmation',
              status: clickjack.status === 'COMPLETED' ? 'COMPLETED' : clickjack.status === 'BLOCKED' ? 'BLOCKED' : 'FAILED',
              summary: clickjack.summary,
              findingCount: clickjack.findings.length,
            });
          } catch (err) {
            const msg = err instanceof Error ? err.message.slice(0, 240) : 'Clickjacking active check failed';
            moduleStatuses.push({ module: 'CLICKJACKING_ACTIVE_SAFE', label: 'Active Clickjacking Confirmation', status: 'FAILED', summary: msg, findingCount: 0 });
          }
        } else {
          moduleStatuses.push({ module: 'CLICKJACKING_ACTIVE_SAFE', label: 'Active Clickjacking Confirmation', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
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
              // Use the already-refreshed config (fresh SESSION_LOGIN token if
              // any), not a stale re-read of the pre-refresh encrypted blob.
              const apiCfg = decryptedApiConfig ?? decryptApiAuthzConfig(job.requestId, securityConfig.apiAuthzConfigEnc);
              const browserLivePaths = (browserAssessment?.sanitizedHar ?? [])
                .filter((h) => !h.blockedByGuard && h.status && h.status >= 200 && h.status < 404 && h.url.startsWith('/'))
                .map((h) => h.url.split('?')[0]!)
                .filter(isLikelyApiEndpoint);
              const discovered = [...new Set([...browserLivePaths, ...discoveredApiSet])].filter(isLikelyApiEndpoint);
              const selectedPaths = (!apiCfg.unauthenticatedPath || !apiCfg.ownerResourcePath || !apiCfg.crossTenantResourcePath)
                ? await selectApiAuthzPaths(discovered, {
                    slmBaseUrl: config().SLM_BASE_URL,
                    slmModel: config().SLM_MODEL,
                  })
                : null;
              const unauthenticatedPath = apiCfg.unauthenticatedPath || selectedPaths?.unauthenticatedPath || '';
              const ownerResourcePath = apiCfg.ownerResourcePath || selectedPaths?.ownerResourcePath || '';
              const crossTenantResourcePath = apiCfg.crossTenantResourcePath || selectedPaths?.crossTenantResourcePath || '';

              const hasAuthA = Boolean(
                apiCfg.ownerBearerToken ||
                  (apiCfg.authType === 'BASIC' && apiCfg.accountAEmail && apiCfg.accountAPassword),
              );
              if (!hasAuthA) {
                moduleStatuses.push({
                  module: 'API_SECURITY',
                  label: 'API Authentication / IDOR Review',
                  status: 'CONFIGURATION_MISSING',
                  summary: 'At least Account A authorized credentials (token, cookie, API key, or Basic auth) are required before running API checks.',
                  findingCount: 0,
                });
              } else if (!unauthenticatedPath || !ownerResourcePath) {
                moduleStatuses.push({
                  module: 'API_SECURITY',
                  label: 'API Authentication / IDOR Review',
                  status: 'NOT_TESTED',
                  summary: 'No safe read-only JSON API endpoints were discovered automatically and no manual paths were provided.',
                  findingCount: 0,
                });
              } else {
                const apiRes = await runReadOnlyApiAuthorizationChecks({
                  baseUrl: request.websiteUrl,
                  approvedScope,
                  unauthenticatedPath,
                  ownerResourcePath,
                  crossTenantResourcePath: crossTenantResourcePath || ownerResourcePath,
                  ownerBearerToken: apiCfg.ownerBearerToken,
                  otherTenantBearerToken: apiCfg.otherTenantBearerToken,
                  authConfig: apiCfg,
                });
                rawFindings.push(...apiRes.findings);
                summaries.push(apiRes.summary);
                scopeNotes.push(apiRes.scopeNote);
                testedParameters += apiRes.testedParameters;
                requestsSent += apiRes.requestsSent;
                tested.push(...apiRes.tested);
                apiCheckTested = apiRes.tested;
                apiCheckHasHtmlFallback = apiRes.findings.some(
                  (f) => f.code === 'API_ENDPOINT_RETURNED_HTML' || f.code === 'API_CROSS_TENANT_RETURNED_HTML',
                );
                apiClaimsMeta = {
                  accountAExpired: apiRes.claimsA?.expired,
                  accountBExpired: apiRes.claimsB?.expired,
                  distinctIdentities: apiRes.distinctIdentities,
                };

                // Token/API capability enumeration: "what can a hacker do with this token".
                // Read-only sweep of discovered endpoints with and without the token.
                let capabilityFindingCount = 0;
                if (discovered.length > 0 && approvedModules.has('TOKEN_API_CAPABILITY')) {
                  try {
                    const capRes = await enumerateTokenCapabilities({
                      baseUrl: request.websiteUrl,
                      approvedScope,
                      discoveredEndpoints: discovered,
                      authConfig: apiCfg,
                    });
                    rawFindings.push(...capRes.findings);
                    summaries.push(capRes.summary);
                    scopeNotes.push(capRes.scopeNote);
                    requestsSent += capRes.requestsSent;
                    capabilityFindingCount = capRes.findings.length;
                    tokenCapabilities = capRes.capabilities;
                  } catch { /* capability sweep is best-effort; authz result already recorded */ }
                }

                // Mutating authorization-boundary tests: cross-tenant BOLA
                // write, mass assignment, privilege escalation, BFLA.
                // State-changing, so this only ever runs when BOTH the
                // MUTATING_AUTHZ_TESTS module tag AND the separate,
                // dedicated mutatingAuthzTestsAuthorized confirmation are
                // present — same two-flag gating as PAYMENT_ACTIVE_TAMPERING.
                if (approvedModules.has('MUTATING_AUTHZ_TESTS')) {
                  try {
                    const mutRes = await runMutatingAuthorizationChecks({
                      baseUrl: request.websiteUrl,
                      approvedScope,
                      ownerResourcePath,
                      crossTenantResourcePath: crossTenantResourcePath || ownerResourcePath,
                      authConfig: apiCfg,
                      mutatingAuthzTestsAuthorized: Boolean(securityConfig?.mutatingAuthzTestsAuthorized),
                    });
                    rawFindings.push(...mutRes.findings);
                    summaries.push(mutRes.summary);
                    scopeNotes.push(mutRes.scopeNote);
                    requestsSent += mutRes.requestsSent;
                    moduleStatuses.push({
                      module: 'MUTATING_AUTHZ_TESTS',
                      label: 'Mutating Authorization Boundary Tests',
                      status: securityConfig?.mutatingAuthzTestsAuthorized ? 'COMPLETED' : 'NOT_TESTED',
                      summary: mutRes.summary,
                      findingCount: mutRes.findings.length,
                    });
                  } catch (err) {
                    const msg = err instanceof Error ? err.message.slice(0, 240) : 'Mutating authorization checks failed';
                    const isGuardBlock = msg.includes('ProductionSafetyGuard blocked');
                    moduleStatuses.push({ module: 'MUTATING_AUTHZ_TESTS', label: 'Mutating Authorization Boundary Tests', status: isGuardBlock ? 'BLOCKED' : 'FAILED', summary: msg, findingCount: 0 });
                  }
                } else {
                  moduleStatuses.push({ module: 'MUTATING_AUTHZ_TESTS', label: 'Mutating Authorization Boundary Tests', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
                }

                // Password-reset flow checks: SAFE_ACTIVE, only ever
                // requests a reset token/email against the synthetic
                // Account A email or a deliberately nonexistent address.
                if (approvedModules.has('PASSWORD_RESET_CHECKS_SAFE')) {
                  if (!apiCfg.passwordResetRequestPath) {
                    moduleStatuses.push({ module: 'PASSWORD_RESET_CHECKS_SAFE', label: 'Password-Reset Flow Checks', status: 'CONFIGURATION_MISSING', summary: 'No passwordResetRequestPath configured.', findingCount: 0 });
                  } else {
                    try {
                      const resetRes = await runPasswordResetChecks({
                        baseUrl: request.websiteUrl,
                        approvedScope,
                        passwordResetRequestPath: apiCfg.passwordResetRequestPath,
                        passwordResetEmailField: apiCfg.passwordResetEmailField,
                        accountAEmail: apiCfg.accountAEmail,
                      });
                      rawFindings.push(...resetRes.findings);
                      summaries.push(resetRes.summary);
                      scopeNotes.push(resetRes.scopeNote);
                      requestsSent += resetRes.requestsSent;
                      moduleStatuses.push({ module: 'PASSWORD_RESET_CHECKS_SAFE', label: 'Password-Reset Flow Checks', status: 'COMPLETED', summary: resetRes.summary, findingCount: resetRes.findings.length });
                    } catch (err) {
                      const msg = err instanceof Error ? err.message.slice(0, 240) : 'Password-reset checks failed';
                      moduleStatuses.push({ module: 'PASSWORD_RESET_CHECKS_SAFE', label: 'Password-Reset Flow Checks', status: 'FAILED', summary: msg, findingCount: 0 });
                    }
                  }
                } else {
                  moduleStatuses.push({ module: 'PASSWORD_RESET_CHECKS_SAFE', label: 'Password-Reset Flow Checks', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
                }

                // GraphQL authorization-boundary tests: cross-tenant BOLA +
                // BFLA via Account A/B, using admin-supplied GraphQL
                // operation bodies. A read-only (query) operation is
                // SAFE_ACTIVE; a mutation-flagged operation additionally
                // requires mutatingAuthzTestsAuthorized, same two-flag
                // gating as MUTATING_AUTHZ_TESTS.
                if (approvedModules.has('API_GRAPHQL_AUTHZ_TESTS')) {
                  if (!apiCfg.graphqlEndpointPath) {
                    moduleStatuses.push({ module: 'API_GRAPHQL_AUTHZ_TESTS', label: 'GraphQL Authorization Boundary Tests', status: 'CONFIGURATION_MISSING', summary: 'No graphqlEndpointPath configured.', findingCount: 0 });
                  } else {
                    try {
                      const gqlAuthzRes = await runGraphqlAuthorizationChecks({
                        baseUrl: request.websiteUrl,
                        approvedScope,
                        graphqlEndpointPath: apiCfg.graphqlEndpointPath,
                        authConfig: apiCfg,
                        mutatingAuthzTestsAuthorized: Boolean(securityConfig?.mutatingAuthzTestsAuthorized),
                      });
                      rawFindings.push(...gqlAuthzRes.findings);
                      summaries.push(gqlAuthzRes.summary);
                      scopeNotes.push(gqlAuthzRes.scopeNote);
                      requestsSent += gqlAuthzRes.requestsSent;
                      moduleStatuses.push({ module: 'API_GRAPHQL_AUTHZ_TESTS', label: 'GraphQL Authorization Boundary Tests', status: 'COMPLETED', summary: gqlAuthzRes.summary, findingCount: gqlAuthzRes.findings.length });
                    } catch (err) {
                      const msg = err instanceof Error ? err.message.slice(0, 240) : 'GraphQL authorization checks failed';
                      const isGuardBlock = msg.includes('ProductionSafetyGuard blocked');
                      moduleStatuses.push({ module: 'API_GRAPHQL_AUTHZ_TESTS', label: 'GraphQL Authorization Boundary Tests', status: isGuardBlock ? 'BLOCKED' : 'FAILED', summary: msg, findingCount: 0 });
                    }
                  }
                } else {
                  moduleStatuses.push({ module: 'API_GRAPHQL_AUTHZ_TESTS', label: 'GraphQL Authorization Boundary Tests', status: 'NOT_TESTED', summary: 'Not enabled in approved scope.', findingCount: 0 });
                }

                moduleStatuses.push({ module: 'API_SECURITY', label: 'API Authentication / IDOR Review', status: 'COMPLETED', summary: apiRes.summary, findingCount: apiRes.findings.length + capabilityFindingCount });
              }
            } catch (err) {
              const msg = err instanceof Error ? err.message.slice(0, 240) : 'API authorization check failed';
              const isGuardBlock = msg.includes('ProductionSafetyGuard blocked');
              moduleStatuses.push({
                module: 'API_SECURITY',
                label: 'API Authentication / IDOR Review',
                status: isGuardBlock ? 'BLOCKED' : 'FAILED',
                summary: msg,
                findingCount: 0,
              });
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
        await flushProgress('payment_assessment', 'COMPLETED');
        await flushProgress('evidence_report', 'RUNNING');

        const findings = deduplicateFindings(rawFindings.map(classifyFinding));

        // Executive narrative (optional SLM, deterministic fallback) for the report.
        const enrichedForReport = findings.map(enrichFinding);
        // Surface the per-finding attacker narrative inline (dashboard reads results.findings).
        const findingsWithNarrative = findings.map((f, index) => ({ ...f, attackerNarrative: enrichedForReport[index]!.attackerNarrative }));
        const runMode = effectiveRunMode(request.approvedModules);
        const reportSummary = buildReportSummary(enrichedForReport, { host: request.websiteHost, environment: paymentAssessment?.testEnvironment, runMode });
        const executiveNarrative = await generateExecutiveNarrative({
          host: request.websiteHost,
          summary: reportSummary,
          findings: enrichedForReport,
          slmBaseUrl: config().SLM_BASE_URL,
          slmModel: config().SLM_MODEL,
        });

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
        await flushProgress('evidence_report', 'COMPLETED');
        const ownerCheck = apiCheckTested.find((t) => t.check === 'owner_access');
        const crossCheck = apiCheckTested.find((t) => t.check === 'cross_tenant_access');
        const hasA = Boolean(
          decryptedApiConfig &&
            (decryptedApiConfig.ownerBearerToken ||
              (decryptedApiConfig.authType === 'BASIC' && decryptedApiConfig.accountAEmail && decryptedApiConfig.accountAPassword)),
        );
        const hasB = Boolean(
          decryptedApiConfig &&
            (decryptedApiConfig.otherTenantBearerToken ||
              (decryptedApiConfig.authType === 'BASIC' && decryptedApiConfig.accountBEmail && decryptedApiConfig.accountBPassword)),
        );
        const accountAStatus = !hasA
          ? 'NOT_CONFIGURED'
          : apiClaimsMeta.accountAExpired
            ? 'FAILED'
            : ownerCheck
              ? ownerCheck.status >= 200 && ownerCheck.status < 300
                ? apiCheckHasHtmlFallback
                  ? 'HTML_FALLBACK'
                  : 'VERIFIED'
                : ownerCheck.status === 404 || ownerCheck.status === 405
                  ? 'NOT_VERIFIED'
                  : 'FAILED'
              : browserAssessment?.authStatus === 'AUTHENTICATED'
                ? 'HEADER_ATTACHED_UNVERIFIED'
                : browserAssessment?.authStatus === 'MANUAL_INTERVENTION_REQUIRED'
                  ? 'MANUAL_INTERVENTION_REQUIRED'
                  : 'NOT_VERIFIED';

        const browserAuthStatus = !browserAssessment
          ? 'UNAUTHENTICATED'
          : browserAssessment.authStatus === 'AUTHENTICATED' && (accountAStatus === 'HTML_FALLBACK' || accountAStatus === 'FAILED' || accountAStatus === 'NOT_VERIFIED')
            ? 'HEADER_ATTACHED_UNVERIFIED'
            : browserAssessment.authStatus;

        const browserAuthDetail = !browserAssessment
          ? 'Browser auth not executed.'
          : browserAuthStatus === 'HEADER_ATTACHED_UNVERIFIED'
            ? 'Auth header was scoped to same-origin requests, but protected account state was not verified on a JSON API.'
            : browserAssessment.authNote;

        const credentialVerification = {
          configured: Boolean(decryptedApiConfig),
          authType: decryptedApiConfig?.authType ?? 'NONE',
          accountA: {
            configured: hasA,
            email: decryptedApiConfig?.accountAEmail ?? null,
            hasPassword: Boolean(decryptedApiConfig?.accountAPassword),
            tokenMask: maskSecret(decryptedApiConfig?.ownerBearerToken),
            status: accountAStatus,
            detail: !hasA
              ? 'Account A credentials not configured.'
              : ownerCheck
                ? ownerCheck.status >= 200 && ownerCheck.status < 300
                  ? apiCheckHasHtmlFallback
                    ? `Returned HTTP ${ownerCheck.status} HTML on ${ownerCheck.path} (verify exact JSON API path).`
                    : `Authenticated JSON response HTTP ${ownerCheck.status} on ${ownerCheck.path}.`
                  : ownerCheck.status === 404 || ownerCheck.status === 405
                    ? `Endpoint ${ownerCheck.path} returned HTTP ${ownerCheck.status} (not found/GET unsupported on this host); enter a valid JSON API path to verify credentials.`
                    : `Rejected with HTTP ${ownerCheck.status} on ${ownerCheck.path}.`
                : browserAssessment?.authNote ?? 'Saved; no verifiable JSON API path discovered yet.',
          },
          accountB: {
            configured: hasB,
            email: decryptedApiConfig?.accountBEmail ?? null,
            hasPassword: Boolean(decryptedApiConfig?.accountBPassword),
            tokenMask: maskSecret(decryptedApiConfig?.otherTenantBearerToken),
            status: !hasB
              ? 'NOT_CONFIGURED'
              : apiClaimsMeta.accountBExpired || apiClaimsMeta.distinctIdentities === false
                ? 'FAILED'
                : crossCheck
                  ? crossCheck.status === 401 || crossCheck.status === 403
                    ? 'VERIFIED'
                    : crossCheck.status >= 200 && crossCheck.status < 300
                      ? apiCheckHasHtmlFallback
                        ? 'HTML_FALLBACK'
                        : 'VERIFIED'
                      : crossCheck.status === 404 || crossCheck.status === 405
                        ? 'NOT_VERIFIED'
                        : 'FAILED'
                  : 'NOT_VERIFIED',
            detail: !hasB
              ? 'Account B not configured (cross-tenant IDOR skipped).'
              : apiClaimsMeta.accountBExpired
                ? 'Account B JWT token is expired. Provide a fresh token.'
                : apiClaimsMeta.distinctIdentities === false
                  ? 'Account B token resolves to the same identity as Account A.'
                  : crossCheck
                    ? crossCheck.status === 404 || crossCheck.status === 405
                      ? `Endpoint ${crossCheck.path} returned HTTP ${crossCheck.status} (not found/GET unsupported); enter a valid JSON API path to verify.`
                      : `Cross-tenant check returned HTTP ${crossCheck.status} on ${crossCheck.path}.`
                    : 'Saved; no verifiable JSON API path discovered yet.',
          },
          browserAuth: {
            status: browserAuthStatus,
            detail: browserAuthDetail,
          },
        };
        const hasIncompleteModules = moduleStatuses.some((m) =>
          ['FAILED', 'ERROR', 'BLOCKED', 'CONFIGURATION_MISSING', 'NOT_TESTED', 'NOT_VERIFIED'].includes(m.status),
        );
        const allFailed = moduleStatuses.length > 0 && moduleStatuses.every((m) => m.status === 'FAILED' || m.status === 'ERROR');
        const overallAssessmentStatus = allFailed ? 'FAILED' : hasIncompleteModules ? 'PARTIALLY_COMPLETED' : 'COMPLETED';
        const results = {
          module: 'deep_security_assessment',
          overallAssessmentStatus,
          summary: summaries.join('; ') || 'Security assessment orchestration completed.',
          scopeNote: scopeNotes.join(' ') || 'Only approved, configured modules within scope were executed.',
          testedParameters,
          requestsSent,
          tested,
          callbackIds,
          discoveredApiEndpoints: [...discoveredApiSet].slice(0, 30),
          liveProgress,
          credentialVerification,
          executiveNarrative,
          riskRating: reportSummary.riskRating,
          postureScore: reportSummary.postureScore,
          runMode,
          ...(tokenCapabilities.length > 0 ? { tokenCapabilities: tokenCapabilities.slice(0, 25) } : {}),
          ...(browserAssessment ? {
            browserAssessment: {
              status: browserAssessment.status,
              authStatus: browserAuthStatus,
              authNote: browserAuthDetail,
              pagesVisitedCount: browserAssessment.pagesVisited.length,
              pagesVisited: browserAssessment.pagesVisited.slice(0, 10),
              discoveredApiEndpoints: browserAssessment.discoveredApiEndpoints.slice(0, 20),
              paymentProvidersDetected: browserAssessment.paymentProvidersDetected,
              sanitizedHarCount: browserAssessment.sanitizedHar.length,
              sanitizedHarSample: browserAssessment.sanitizedHar.slice(0, 12),
              cookiesObservedCount: browserAssessment.cookiesObserved.length,
              sensitiveStorageKeys: browserAssessment.sensitiveStorageKeys,
              blockedRequestsCount: browserAssessment.blockedRequestsCount,
              thirdPartyAllowedCount: browserAssessment.thirdPartyAllowedCount,
              screenshotsCaptured: browserAssessment.screenshotsCaptured,
              cleanupCompleted: browserAssessment.cleanupCompleted,
            },
          } : {}),
          ...(apiGraphqlAssessment ? { apiGraphqlAssessment } : {}),
          ...(paymentAssessment ? { paymentAssessment } : {}),
          moduleStatuses,
          findings: findingsWithNarrative,
          ...(findingDelta ? { findingDelta } : {}),
          ...(scriptBaseline ? { scriptBaseline } : {}),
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
