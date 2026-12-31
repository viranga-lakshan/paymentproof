import { prisma, type Prisma } from '@paymentproof/database';
import { httpUrlSchema, z } from '@paymentproof/validation';
import { IMPLEMENTED_DEEP_SCAN_MODULES } from './module-tags';
import { effectiveRunMode, fullTierModules } from './run-mode';
import { Router, type NextFunction, type Request, type Response } from 'express';
import { randomUUID } from 'node:crypto';
import ipaddr from 'ipaddr.js';
import { normalizeHost, normalizeHostPattern, SecretBox } from '@paymentproof/security-utils';
import { config } from '../../config/env';
import { audit } from '../../lib/audit';
import { tenant } from '../../lib/context';
import { AppError, forbidden, notFound, unprocessable } from '../../lib/errors';
import { logger } from '../../lib/logger';
import { parse } from '../../lib/validate';
import { requireAuth, requireMfa, requireOrg, requirePermission } from '../../middleware/auth';
import { publicScanLimiter } from '../../middleware/rate-limit';
import { PublicScanError, runPublicScan } from '../public-scan/engine';
import { renderAssessmentPdf } from './pdf-report';
import { buildAssessmentJsonReport, buildAssessmentSarifReport } from './export-formats';
import { buildReportSummary, enrichFinding } from './report-model';
import { runReadOnlyApiAuthorizationChecks } from './api-authz-live';
import { applyLoginDiscovery, ensureLoginShape, refreshSessionLoginCredentials } from './session-login';
import { discoverLoginFlow } from './login-flow-discovery';
import { isLabHostAllowed } from '../../lib/network';
import { runDatabaseMetadataReview } from './database-metadata';
import {
  decryptApiAuthzConfig,
  encryptApiAuthzConfig,
  encryptDbMetadataConfig,
  ensureWebsiteSecurityConfig,
  maskSecret,
  serializeMaskedWebsiteConfig,
} from './website-config';

export const deepScanRequestsRouter = Router();
const modules = ['PASSIVE_WEBSITE_SCAN', 'SQL_INJECTION_SAFE', 'API_SECURITY', 'AUTHENTICATION', 'CONFIGURATION', 'TLS_HEADERS', 'WEBSITE_CRAWL', 'XSS_REFLECTION_SAFE', 'SSRF_CALLBACK_SAFE', 'DATABASE_METADATA', 'PAYMENT_PRICE_INTEGRITY', 'TOKEN_API_CAPABILITY', 'DOM_XSS_BROWSER'] as const;
const approvalSchema = z.object({
  documentsReceived: z.literal(true),
  approvedScope: z.array(z.string().trim().min(1).max(253)).min(1).max(20),
  approvedModules: z.array(z.enum(modules)).min(1).max(modules.length),
  reviewNotes: z.string().trim().min(5).max(4000),
  validityDays: z.number().int().min(1).max(30).default(7),
});
type DeepScanRequestRow = {
  id: string; organizationId: string; companyName: string; contactName?: string; contactEmail?: string;
  websiteUrl: string; websiteHost: string; requestedScope: string[]; requestedModules: string[];
  documentEmailSent: boolean; documentReference: string | null; documentsReceived: boolean;
  reviewNotes: string | null; status: string; approvedScope: string[] | null; approvedModules: string[] | null;
  approvedAt: Date | null; expiresAt: Date | null; createdAt: Date; organizationName?: string;
};

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function assertUuid(id: string | undefined, resource: string): string {
  if (!id || !UUID_RE.test(id)) throw notFound(resource);
  return id;
}

function requirePlatformAdmin(req: Request, _res: Response, next: NextFunction) {
  if (req.ctx.user?.platformRole !== 'SUPER_ADMIN') return next(forbidden('Platform administrator access required', 'PLATFORM_ADMIN_REQUIRED'));
  next();
}
function hostOf(value: string) {
  const url = new URL(value);
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw unprocessable('INVALID_URL', 'Only HTTP and HTTPS websites are accepted');
  if (url.username || url.password || (url.port && !['80', '443', '8080', '8443'].includes(url.port))) {
    throw unprocessable('INVALID_URL', 'URL credentials or non-standard ports are not accepted');
  }
  const host = normalizeHost(url.hostname);
  if (ipaddr.isValid(host) || host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || !host.includes('.')) {
    throw unprocessable('NON_PUBLIC_DOMAIN', 'Deep scan requests require a public domain name');
  }
  return host;
}
function safeScope(scope: string[], host: string) {
  let normalized: string[];
  try { normalized = [...new Set(scope.map(normalizeHostPattern))]; } catch { throw unprocessable('SCOPE_MISMATCH', 'Invalid host scope pattern'); }
  if (normalized.some((s) => { const base = s.startsWith('*.') ? s.slice(2) : s; return base !== host && !base.endsWith('.' + host); })) {
    throw unprocessable('SCOPE_MISMATCH', 'Scope must be the submitted website host or a related subdomain');
  }
  return normalized;
}

function adminApprovedScope(scope: string[], host: string) {
  let normalized: string[];
  try { normalized = [...new Set(scope.map(normalizeHostPattern))]; } catch { throw unprocessable('SCOPE_MISMATCH', 'Invalid host scope pattern'); }
  if (!normalized.includes(host)) {
    throw unprocessable('SCOPE_REQUIRED', 'Approved scope must include the submitted website host');
  }
  return normalized;
}
function platformUser(req: Request) {
  if (!req.ctx.user) throw forbidden('Authentication required');
  return req.ctx.user;
}

function findingDeltaNote(value: unknown): string {
  if (!value || typeof value !== 'object') return '';
  const delta = value as Record<string, unknown>;
  const labels = ['new', 'persistent', 'resolved'] as const;
  const parts = labels.map((key) => key + ': ' + (Array.isArray(delta[key]) ? (delta[key] as unknown[]).map(String).join(', ') || 'none' : 'none'));
  return ' Retest comparison — ' + parts.join('; ') + '.';
}

type CompletedRunRow = {
  id: string; requestId: string; organizationId: string; status: string; results: unknown; completedAt: Date | null;
  websiteHost: string; companyName: string;
};

/**
 * Loads a completed run and builds the exact sanitized `AssessmentReportInput`
 * the PDF renderer consumes — the single source of truth shared by the PDF,
 * JSON and SARIF export routes so none of them can diverge or leak more than
 * the others. `orgId` scopes the lookup for org-facing routes; pass `null`
 * for the platform-admin routes, which look up by run id alone.
 */
async function loadAssessmentReportInput(runId: string, orgId: string | null): Promise<{
  run: CompletedRunRow;
  input: Parameters<typeof renderAssessmentPdf>[0];
}> {
  const rows = orgId
    ? await prisma.$queryRawUnsafe<CompletedRunRow[]>(
        'SELECT r."id",r."requestId",r."organizationId",r."status",r."results",r."completedAt",d."websiteHost",d."companyName" FROM "DeepScanRun" r JOIN "DeepScanRequest" d ON d."id"=r."requestId" WHERE r."id"=$1::uuid AND r."organizationId"=$2::uuid AND d."organizationId"=$2::uuid LIMIT 1',
        runId, orgId,
      )
    : await prisma.$queryRawUnsafe<CompletedRunRow[]>(
        'SELECT r."id",r."requestId",r."organizationId",r."status",r."results",r."completedAt",d."websiteHost",d."companyName" FROM "DeepScanRun" r JOIN "DeepScanRequest" d ON d."id"=r."requestId" WHERE r."id"=$1::uuid LIMIT 1',
        runId,
      );
  const run = rows[0];
  if (!run) throw notFound('Assessment run');
  if (run.status !== 'COMPLETED' || !run.results || typeof run.results !== 'object') {
    throw unprocessable('REPORT_NOT_READY', 'A completed assessment with stored results is required');
  }
  const result = run.results as Record<string, unknown>;
  const findings = Array.isArray(result.findings)
    ? result.findings.filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === 'object').slice(0, 100)
    : [];
  const callbackIds = Array.isArray(result.callbackIds) ? result.callbackIds.filter((id): id is string => typeof id === 'string') : [];
  const callbackRecords = callbackIds.length ? await prisma.ssrfCallbackToken.findMany({
    where: { id: { in: callbackIds }, organizationId: run.organizationId },
    select: { id: true, hitCount: true, firstSeenAt: true, lastSeenAt: true },
  }) : [];
  const callbackHits = callbackRecords.reduce((sum, callback) => sum + callback.hitCount, 0);
  if (callbackHits > 0 && !findings.some((finding) => finding.code === 'SSRF_CALLBACK_CONFIRMED')) findings.push({
    code: 'SSRF_CALLBACK_CONFIRMED',
    title: 'Server-side request reached the controlled callback receiver',
    severity: 'HIGH',
    confidence: 'HIGH',
    description: 'The operator-controlled external callback endpoint received a request associated with this assessment token. This confirms an outbound request from the target environment, but does not prove access to an internal service or private data.',
    recommendation: 'Trace the affected URL-fetch feature, enforce destination allowlists, reject private/loopback/link-local/metadata addresses after DNS resolution, and validate every redirect hop.',
    evidence: {
      callbackHits,
      firstSeenAt: callbackRecords.find((callback) => callback.firstSeenAt)?.firstSeenAt?.toISOString() ?? null,
      lastSeenAt: callbackRecords.find((callback) => callback.lastSeenAt)?.lastSeenAt?.toISOString() ?? null,
    },
  });
  const moduleStatuses = Array.isArray(result.moduleStatuses)
    ? (result.moduleStatuses as Array<{ module: string; label?: string; status: string; summary?: string; findingCount?: number }>)
    : undefined;
  const apiGraphqlAssessment = result.apiGraphqlAssessment && typeof result.apiGraphqlAssessment === 'object'
    ? (result.apiGraphqlAssessment as Parameters<typeof renderAssessmentPdf>[0]['apiGraphqlAssessment'])
    : undefined;
  const paymentAssessment = result.paymentAssessment && typeof result.paymentAssessment === 'object'
    ? (result.paymentAssessment as Parameters<typeof renderAssessmentPdf>[0]['paymentAssessment'])
    : undefined;
  const browserAssessment = result.browserAssessment && typeof result.browserAssessment === 'object'
    ? (result.browserAssessment as Parameters<typeof renderAssessmentPdf>[0]['browserAssessment'])
    : undefined;
  const credentialVerification = result.credentialVerification && typeof result.credentialVerification === 'object'
    ? (result.credentialVerification as Parameters<typeof renderAssessmentPdf>[0]['credentialVerification'])
    : undefined;
  const effectiveStatus = typeof result.overallAssessmentStatus === 'string'
    ? result.overallAssessmentStatus
    : run.status;
  const input: Parameters<typeof renderAssessmentPdf>[0] = {
    title: `Security Assessment - ${run.companyName}`,
    generatedAt: run.completedAt ?? new Date(),
    requestId: run.requestId,
    runId: run.id,
    host: run.websiteHost,
    status: effectiveStatus,
    summary: String(result.summary ?? 'Assessment completed; see finding list.'),
    scopeNote: String(result.scopeNote ?? 'Only approved modules and scope were assessed.') + findingDeltaNote(result.findingDelta),
    moduleStatuses,
    apiGraphqlAssessment,
    paymentAssessment,
    browserAssessment,
    credentialVerification,
    executiveNarrative: typeof result.executiveNarrative === 'string' ? result.executiveNarrative : undefined,
    runMode: result.runMode === 'PASSIVE' || result.runMode === 'SAFE_ACTIVE' || result.runMode === 'FULL'
      ? result.runMode
      : (moduleStatuses ? effectiveRunMode(moduleStatuses.map((m) => m.module)) : undefined),
    findings,
  };
  return { run, input };
}

async function loadRetestParent(parentId: string | undefined, requestId: string, organizationId: string, expectedModule: string) {
  if (!parentId) return null;
  const rows = await prisma.$queryRawUnsafe<Array<{ id: string; results: unknown }>>(
    'SELECT "id","results" FROM "DeepScanRun" WHERE "id"=$1::uuid AND "requestId"=$2::uuid AND "organizationId"=$3::uuid AND "status"=\'COMPLETED\' LIMIT 1',
    parentId, requestId, organizationId,
  );
  if (!rows[0]) throw unprocessable('INVALID_RETEST_PARENT', 'Retest parent must be a completed run for this approved request');
  const previousResults = rows[0].results && typeof rows[0].results === 'object' ? rows[0].results as Record<string, unknown> : {};
  if (previousResults.module !== expectedModule) throw unprocessable('RETEST_MODULE_MISMATCH', 'Retest parent must be from the same assessment module');
  return rows[0];
}

function calculateFindingDelta(current: unknown[], previousResults: unknown) {
  const previous = previousResults && typeof previousResults === 'object' && Array.isArray((previousResults as Record<string, unknown>).findings)
    ? (previousResults as { findings: unknown[] }).findings : [];
  const codes = (items: unknown[]) => items.map((item) => item && typeof item === 'object' && 'code' in item ? String((item as { code: unknown }).code) : 'UNKNOWN');
  const oldCodes = codes(previous);
  const newCodes = codes(current);
  return {
    new: [...new Set(newCodes.filter((code) => !oldCodes.includes(code)))],
    persistent: [...new Set(newCodes.filter((code) => oldCodes.includes(code)))],
    resolved: [...new Set(oldCodes.filter((code) => !newCodes.includes(code)))],
  };
}

deepScanRequestsRouter.get('/', requireAuth(), requireOrg, requirePermission('publicscan.view'), async (req, res) => {
  const { org } = tenant(req);
  const rows = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'SELECT * FROM "DeepScanRequest" WHERE "organizationId"=$1::uuid ORDER BY "createdAt" DESC LIMIT 100', org.id,
  );
  const configs = rows.length
    ? await prisma.websiteSecurityConfig.findMany({
        where: { requestId: { in: rows.map((r) => r.id) }, organizationId: org.id },
        select: { requestId: true, passiveScanId: true },
      })
    : [];
  const passiveIds = configs.map((c) => c.passiveScanId).filter((id): id is string => Boolean(id));
  const passiveScans = passiveIds.length
    ? await prisma.publicScan.findMany({
        where: { id: { in: passiveIds }, organizationId: org.id },
        select: { id: true, status: true, overallRiskScore: true, completedAt: true, error: true },
      })
    : [];
  const cfgByReq = new Map(configs.map((c) => [c.requestId, c]));
  const scanById = new Map(passiveScans.map((s) => [s.id, s]));
  res.json({
    items: rows.map((row) => {
      const cfg = cfgByReq.get(row.id);
      const scan = cfg?.passiveScanId ? scanById.get(cfg.passiveScanId) ?? null : null;
      return { ...row, passiveScan: scan };
    }),
  });
});

const clientSubmitSchema = z.object({
  websiteUrl: httpUrlSchema,
  email: z.email().trim().toLowerCase().max(254),
});

/**
 * Simple client website submission: clients only supply Website URL + Email.
 * Validates the public domain, creates a PENDING_REVIEW intake record for the
 * admin dashboard, runs a read-only Passive Website Scan, and notifies admins.
 */
deepScanRequestsRouter.post('/submit', publicScanLimiter, requireAuth(), requireOrg, requirePermission('publicscan.create'), async (req, res) => {
  const { user, org } = tenant(req);
  const input = parse(clientSubmitSchema, req.body);
  const websiteHost = hostOf(input.websiteUrl);
  const id = randomUUID();
  const companyName = websiteHost;
  const contactName = input.email.split('@')[0]?.slice(0, 150) || 'Client Contact';
  const requestedModules = ['PASSIVE_WEBSITE_SCAN'];

  const rows = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'INSERT INTO "DeepScanRequest" ("id","organizationId","requestedById","companyName","contactName","contactEmail","websiteUrl","websiteHost","requestedScope","requestedModules","documentEmailSent","updatedAt") VALUES ($1::uuid,$2::uuid,$3::uuid,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,FALSE,NOW()) RETURNING *',
    id, org.id, user.id, companyName, contactName, input.email,
    input.websiteUrl, websiteHost, JSON.stringify([websiteHost]), JSON.stringify(requestedModules),
  );

  const passiveScan = await prisma.publicScan.create({
    data: { organizationId: org.id, createdById: user.id, url: input.websiteUrl, host: websiteHost, status: 'RUNNING', modules: [] },
  });
  await ensureWebsiteSecurityConfig(id, org.id, [websiteHost], passiveScan.id);

  // Notify platform admins (best-effort).
  const admins = await prisma.user.findMany({ where: { platformRole: 'SUPER_ADMIN' }, select: { id: true }, take: 20 });
  if (admins.length) {
    await prisma.notification.createMany({
      data: admins.map((admin) => ({
        organizationId: org.id,
        userId: admin.id,
        type: 'WEBSITE_REVIEW_PENDING',
        title: `New website awaiting review: ${websiteHost}`,
        body: `Submitted by ${input.email} (${input.websiteUrl}). Passive scan started; review and configure modules in Deep Scan Reviews.`,
      })),
    }).catch(() => undefined);
  }

  await audit(req, {
    action: 'deepscan.client_submitted',
    entityType: 'DeepScanRequest',
    entityId: id,
    organizationId: org.id,
    metadata: { websiteHost, passiveScanId: passiveScan.id },
  });

  // Trigger read-only passive scan only (never runs intrusive active checks).
  void (async () => {
    try {
      const report = await runPublicScan(input.websiteUrl, { maxPages: 12, maxDepth: 2, allowedHostPatterns: [websiteHost] });
      await prisma.publicScan.update({
        where: { id: passiveScan.id },
        data: { status: 'COMPLETED', host: report.host, modules: report.modules as unknown as Prisma.InputJsonValue, overallRiskScore: report.overallRiskScore, completedAt: new Date() },
      });
    } catch (err) {
      const message = err instanceof PublicScanError ? err.message : 'The passive scan could not be completed';
      await prisma.publicScan.update({
        where: { id: passiveScan.id },
        data: { status: 'FAILED', error: message, completedAt: new Date() },
      }).catch(() => undefined);
    }
  })().catch((err) => logger.error({ err, scanId: passiveScan.id }, 'client submission passive scan failed'));

  res.status(201).json({
    request: rows[0],
    passiveScan: { id: passiveScan.id, status: passiveScan.status, url: passiveScan.url, host: passiveScan.host },
  });
});



const adminCreateSchema = z.object({
  organizationId: z.uuid(),
  companyName: z.string().trim().min(2).max(200).optional(),
  contactName: z.string().trim().min(2).max(150).optional(),
  contactEmail: z.email().trim().toLowerCase().max(254),
  websiteUrl: httpUrlSchema,
  documentReference: z.string().trim().max(500).optional(),
  includeSqlInjection: z.boolean().default(false),
  includeReflectedXss: z.boolean().default(false),
  includeSsrfCallback: z.boolean().default(false),
  includeApiSecurity: z.boolean().default(false),
  includeDatabaseMetadata: z.boolean().default(false),
  includePaymentPriceIntegrity: z.boolean().default(false),
  includeTokenCapability: z.boolean().default(false),
  includeDomXss: z.boolean().default(false),
  approveImmediately: z.boolean().default(false),
  reviewNotes: z.string().trim().min(5).max(4000).optional(),
  validityDays: z.number().int().min(1).max(30).default(7),
});

deepScanRequestsRouter.get('/admin/organizations', requireAuth(), requirePlatformAdmin, async (_req, res) => {
  const organizations = await prisma.organization.findMany({
    select: { id: true, name: true },
    orderBy: { name: 'asc' },
    take: 500,
  });
  res.json({ items: organizations });
});

deepScanRequestsRouter.post('/admin', requireAuth(), requirePlatformAdmin, requireMfa, async (req, res) => {
  const user = platformUser(req);
  const input = parse(adminCreateSchema, req.body);
  const organization = await prisma.organization.findUnique({ where: { id: input.organizationId }, select: { id: true, name: true } });
  if (!organization) throw notFound('Organization');
  const websiteHost = hostOf(input.websiteUrl);
  const companyName = input.companyName || websiteHost || organization.name;
  const contactName = input.contactName || input.contactEmail.split('@')[0]?.slice(0, 150) || 'Authorized Contact';
  const id = randomUUID();
  const requestedModules = ['PASSIVE_WEBSITE_SCAN', ...(input.includeSqlInjection ? ['SQL_INJECTION_SAFE'] : []), ...(input.includeReflectedXss ? ['XSS_REFLECTION_SAFE'] : []), ...(input.includeSsrfCallback ? ['SSRF_CALLBACK_SAFE'] : []), ...(input.includeApiSecurity ? ['API_SECURITY'] : []), ...(input.includeDatabaseMetadata ? ['DATABASE_METADATA'] : []), ...(input.includePaymentPriceIntegrity ? ['PAYMENT_PRICE_INTEGRITY'] : []), ...(input.includeTokenCapability ? ['TOKEN_API_CAPABILITY'] : []), ...(input.includeDomXss ? ['DOM_XSS_BROWSER'] : [])];
  if (input.approveImmediately) {
    const now = new Date();
    const expiresAt = new Date(now.getTime() + input.validityDays * 86400_000);
    const scope = safeScope([websiteHost], websiteHost);
    const notes = input.reviewNotes ?? 'Manually reviewed and approved by platform administrator upon client intake.';
    const rows = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
      'INSERT INTO "DeepScanRequest" ("id","organizationId","requestedById","companyName","contactName","contactEmail","websiteUrl","websiteHost","requestedScope","requestedModules","documentEmailSent","documentReference","status","documentsReceived","approvedScope","approvedModules","reviewNotes","approvedById","approvedAt","expiresAt","updatedAt") VALUES ($1::uuid,$2::uuid,$3::uuid,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,TRUE,$11,\'APPROVED\',TRUE,$9::jsonb,$10::jsonb,$12,$3::uuid,$13,$14,$13) RETURNING *',
      id, input.organizationId, user.id, companyName, contactName, input.contactEmail,
      input.websiteUrl, websiteHost, JSON.stringify(scope), JSON.stringify(requestedModules), input.documentReference ?? null,
      notes, now, expiresAt,
    );
    await prisma.websiteSecurityConfig.upsert({
      where: { requestId: id },
      create: {
        id: randomUUID(),
        requestId: id,
        organizationId: input.organizationId,
        approvedScope: scope,
        sqlInjectionEnabled: input.includeSqlInjection,
        xssReflectionEnabled: input.includeReflectedXss,
        ssrfCallbackEnabled: input.includeSsrfCallback,
        apiAuthzEnabled: input.includeApiSecurity,
        databaseMetadataEnabled: input.includeDatabaseMetadata,
        paymentPriceIntegrityEnabled: input.includePaymentPriceIntegrity,
        updatedById: user.id,
      },
      update: {
        approvedScope: scope,
        sqlInjectionEnabled: input.includeSqlInjection,
        xssReflectionEnabled: input.includeReflectedXss,
        ssrfCallbackEnabled: input.includeSsrfCallback,
        apiAuthzEnabled: input.includeApiSecurity,
        databaseMetadataEnabled: input.includeDatabaseMetadata,
        paymentPriceIntegrityEnabled: input.includePaymentPriceIntegrity,
        updatedById: user.id,
      },
    });
    await audit(req, { action: 'deepscan.admin_created', entityType: 'DeepScanRequest', entityId: id, organizationId: input.organizationId, metadata: { websiteHost, requestedModules, documentReference: input.documentReference ?? null } });
    await audit(req, { action: 'deepscan.approved', entityType: 'DeepScanRequest', entityId: id, organizationId: input.organizationId, metadata: { approvedScope: scope, approvedModules: requestedModules, expiresAt } });
    return res.status(201).json({ request: rows[0] });
  }
  const rows = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'INSERT INTO "DeepScanRequest" ("id","organizationId","requestedById","companyName","contactName","contactEmail","websiteUrl","websiteHost","requestedScope","requestedModules","documentEmailSent","documentReference","updatedAt") VALUES ($1::uuid,$2::uuid,$3::uuid,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,TRUE,$11,NOW()) RETURNING *',
    id, input.organizationId, user.id, companyName, contactName, input.contactEmail,
    input.websiteUrl, websiteHost, JSON.stringify([websiteHost]), JSON.stringify(requestedModules), input.documentReference ?? null,
  );
  await ensureWebsiteSecurityConfig(id, input.organizationId, [websiteHost]);
  if (input.includePaymentPriceIntegrity) {
    await prisma.websiteSecurityConfig.update({ where: { requestId: id }, data: { paymentPriceIntegrityEnabled: true } });
  }
  await audit(req, { action: 'deepscan.admin_created', entityType: 'DeepScanRequest', entityId: id, organizationId: input.organizationId, metadata: { websiteHost, requestedModules, documentReference: input.documentReference ?? null } });
  res.status(201).json({ request: rows[0] });
});

deepScanRequestsRouter.get('/runs', requireAuth(), requireOrg, requirePermission('publicscan.view'), async (req, res) => {
  const { org } = tenant(req);
  const runs = await prisma.$queryRawUnsafe<Array<Record<string, unknown>>>(
    'SELECT "id","requestId","status","results","error","startedAt","completedAt","retestOfRunId" FROM "DeepScanRun" WHERE "organizationId"=$1::uuid ORDER BY "startedAt" DESC LIMIT 50',
    org.id,
  );
  const items = await Promise.all(runs.map(async (run) => {
    const result = run.results && typeof run.results === 'object' ? run.results as Record<string, unknown> : {};
    const ids = Array.isArray(result.callbackIds) ? result.callbackIds.filter((id): id is string => typeof id === 'string') : [];
    const ssrfCallbacks = ids.length ? await prisma.ssrfCallbackToken.findMany({
      where: { id: { in: ids }, organizationId: org.id },
      select: { id: true, hitCount: true, firstSeenAt: true, lastSeenAt: true, expiresAt: true },
    }) : [];
    const callbackHits = ssrfCallbacks.reduce((sum, callback) => sum + callback.hitCount, 0);
    const findings = Array.isArray(result.findings) ? [...result.findings] : [];
    let moduleStatuses = Array.isArray(result.moduleStatuses) ? [...result.moduleStatuses] : undefined;
    if (callbackHits > 0 && !findings.some((finding) => finding && typeof finding === 'object' && 'code' in finding && (finding as {code: unknown}).code === 'SSRF_CALLBACK_CONFIRMED')) {
      findings.push({
        code: 'SSRF_CALLBACK_CONFIRMED',
        title: 'Server-side request reached the controlled callback receiver',
        severity: 'HIGH',
        confidence: 'HIGH',
        classification: 'CONFIRMED',
        description: 'The operator-controlled external callback endpoint received a request associated with this assessment token. This confirms an outbound request from the target environment, but does not prove access to an internal service or private data.',
        recommendation: 'Trace the affected URL-fetch feature, enforce destination allowlists, reject private/loopback/link-local/metadata addresses after DNS resolution, and validate every redirect hop.',
        evidence: { callbackHits, firstSeenAt: ssrfCallbacks.find((callback) => callback.firstSeenAt)?.firstSeenAt?.toISOString() ?? null, lastSeenAt: ssrfCallbacks.find((callback) => callback.lastSeenAt)?.lastSeenAt?.toISOString() ?? null },
      });
    }
    if (callbackHits > 0 && moduleStatuses) {
      moduleStatuses = moduleStatuses.map((mod) =>
        mod && typeof mod === 'object' && (mod as { module?: string }).module === 'SSRF_CALLBACK_SAFE'
          ? { ...(mod as Record<string, unknown>), status: 'COMPLETED', findingCount: Math.max(1, Number((mod as { findingCount?: number }).findingCount ?? 0)) }
          : mod,
      );
    }
    return { ...run, results: { ...result, findings, ...(moduleStatuses ? { moduleStatuses } : {}) }, ssrfCallbacks };
  }));
  res.json({ items });
});

deepScanRequestsRouter.post('/runs/:runId/reports', requireAuth(), requireOrg, requirePermission('publicscan.view'), async (req, res) => {
  const { org } = tenant(req);
  const runId = assertUuid(req.params.runId, 'Assessment run');
  const userId = req.ctx.user!.id;
  const rows = await prisma.$queryRawUnsafe<Array<{
    id: string; requestId: string; status: string; results: unknown; completedAt: Date | null;
    websiteHost: string; companyName: string;
  }>>(
    'SELECT r."id",r."requestId",r."status",r."results",r."completedAt",d."websiteHost",d."companyName" FROM "DeepScanRun" r JOIN "DeepScanRequest" d ON d."id"=r."requestId" WHERE r."id"=$1::uuid AND r."organizationId"=$2::uuid AND d."organizationId"=$2::uuid LIMIT 1',
    runId, org.id,
  );
  const run = rows[0];
  if (!run) throw notFound('Assessment run');
  if (run.status !== 'COMPLETED' || !run.results || typeof run.results !== 'object') {
    throw unprocessable('REPORT_NOT_READY', 'A completed assessment with stored results is required');
  }
  const result = run.results as Record<string, unknown>;
  const findings = Array.isArray(result.findings)
    ? result.findings.filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === 'object').slice(0, 100)
    : [];
  const callbackIds = Array.isArray(result.callbackIds) ? result.callbackIds.filter((id): id is string => typeof id === 'string') : [];
  const callbackRecords = callbackIds.length ? await prisma.ssrfCallbackToken.findMany({
    where: { id: { in: callbackIds }, organizationId: org.id },
    select: { id: true, hitCount: true, firstSeenAt: true, lastSeenAt: true },
  }) : [];
  const callbackHits = callbackRecords.reduce((sum, callback) => sum + callback.hitCount, 0);
  if (callbackHits > 0 && !findings.some((finding) => finding.code === 'SSRF_CALLBACK_CONFIRMED')) findings.push({
    code: 'SSRF_CALLBACK_CONFIRMED',
    title: 'Server-side request reached the controlled callback receiver',
    severity: 'HIGH',
    confidence: 'HIGH',
    description: 'The operator-controlled external callback endpoint received a request associated with this assessment token. This confirms an outbound request from the target environment, but does not prove access to an internal service or private data.',
    recommendation: 'Trace the affected URL-fetch feature, enforce destination allowlists, reject private/loopback/link-local/metadata addresses after DNS resolution, and validate every redirect hop.',
    evidence: {
      callbackHits,
      firstSeenAt: callbackRecords.find((callback) => callback.firstSeenAt)?.firstSeenAt?.toISOString() ?? null,
      lastSeenAt: callbackRecords.find((callback) => callback.lastSeenAt)?.lastSeenAt?.toISOString() ?? null,
    },
  });
  const moduleStatuses = Array.isArray(result.moduleStatuses)
    ? (result.moduleStatuses as Array<{ module: string; label?: string; status: string; summary?: string; findingCount?: number }>)
    : undefined;
  const apiGraphqlAssessment = result.apiGraphqlAssessment && typeof result.apiGraphqlAssessment === 'object'
    ? (result.apiGraphqlAssessment as Parameters<typeof renderAssessmentPdf>[0]['apiGraphqlAssessment'])
    : undefined;
  const paymentAssessment = result.paymentAssessment && typeof result.paymentAssessment === 'object'
    ? (result.paymentAssessment as Parameters<typeof renderAssessmentPdf>[0]['paymentAssessment'])
    : undefined;
  const browserAssessment = result.browserAssessment && typeof result.browserAssessment === 'object'
    ? (result.browserAssessment as Parameters<typeof renderAssessmentPdf>[0]['browserAssessment'])
    : undefined;
  const credentialVerification = result.credentialVerification && typeof result.credentialVerification === 'object'
    ? (result.credentialVerification as Parameters<typeof renderAssessmentPdf>[0]['credentialVerification'])
    : undefined;
  const effectiveStatus = typeof result.overallAssessmentStatus === 'string'
    ? result.overallAssessmentStatus
    : run.status;
  const report = await renderAssessmentPdf({
    title: `Security Assessment - ${run.companyName}`,
    generatedAt: run.completedAt ?? new Date(),
    requestId: run.requestId,
    runId: run.id,
    host: run.websiteHost,
    status: effectiveStatus,
    summary: String(result.summary ?? 'Assessment completed; see finding list.'),
    scopeNote: String(result.scopeNote ?? 'Only approved modules and scope were assessed.') + findingDeltaNote(result.findingDelta),
    moduleStatuses,
    apiGraphqlAssessment,
    paymentAssessment,
    browserAssessment,
    credentialVerification,
    executiveNarrative: typeof result.executiveNarrative === 'string' ? result.executiveNarrative : undefined,
    findings,
  });
  const snapshot = {
    requestId: run.requestId, runId: run.id, host: run.websiteHost, companyName: run.companyName,
    completedAt: run.completedAt?.toISOString() ?? null, summary: String(result.summary ?? ''),
    scopeNote: String(result.scopeNote ?? '') + findingDeltaNote(result.findingDelta), findings, callbackObservations: callbackRecords, findingDelta: result.findingDelta ?? null, reportSha256: report.sha256,
  };
  const saved = await prisma.deepScanReport.create({
    data: { id: randomUUID(), organizationId: org.id, runId: run.id, generatedById: userId, sha256: report.sha256, contentBytes: new Uint8Array(report.bytes), snapshot: JSON.parse(JSON.stringify(snapshot)) },
    select: { id: true, sha256: true, createdAt: true },
  });
  await audit(req, { action: 'deepscan.report.generated', entityType: 'DeepScanReport', entityId: saved.id, organizationId: org.id, metadata: { runId: run.id, sha256: saved.sha256, immutableSnapshot: true } });
  res.status(201).json({ report: saved });
});

deepScanRequestsRouter.get('/reports/:reportId.pdf', requireAuth(), requireOrg, requirePermission('publicscan.view'), async (req, res) => {
  const { org } = tenant(req);
  const reportId = assertUuid(req.params.reportId, 'Security report');
  const report = await prisma.deepScanReport.findFirst({
    where: { id: reportId, organizationId: org.id },
    select: { id: true, sha256: true, contentBytes: true, createdAt: true },
  });
  if (!report) throw notFound('Security report');
  res.setHeader('content-type', 'application/pdf');
  res.setHeader('content-disposition', `attachment; filename="paymentproof-report-${report.id}.pdf"`);
  res.setHeader('content-length', String(report.contentBytes.length));
  res.setHeader('x-report-sha256', report.sha256);
  res.setHeader('x-report-created-at', report.createdAt.toISOString());
  res.setHeader('cache-control', 'private, no-store');
  res.status(200).send(Buffer.from(report.contentBytes));
});

deepScanRequestsRouter.get('/runs/:runId/report.pdf', requireAuth(), requireOrg, requirePermission('publicscan.view'), async (req, res) => {
  const { org } = tenant(req);
  const runId = assertUuid(req.params.runId, 'Assessment run');
  const { run, input } = await loadAssessmentReportInput(runId, org.id);
  const report = await renderAssessmentPdf(input);
  res.setHeader('content-type', 'application/pdf');
  res.setHeader('content-disposition', `attachment; filename="paymentproof-assessment-${run.id}.pdf"`);
  res.setHeader('content-length', String(report.bytes.length));
  res.setHeader('x-report-sha256', report.sha256);
  res.setHeader('cache-control', 'private, no-store');
  res.status(200).send(report.bytes);
});

deepScanRequestsRouter.get('/runs/:runId/report.json', requireAuth(), requireOrg, requirePermission('publicscan.view'), async (req, res) => {
  const { org } = tenant(req);
  const runId = assertUuid(req.params.runId, 'Assessment run');
  const { run, input } = await loadAssessmentReportInput(runId, org.id);
  const report = buildAssessmentJsonReport(input);
  res.setHeader('content-type', 'application/json');
  res.setHeader('content-disposition', `attachment; filename="paymentproof-assessment-${run.id}.json"`);
  res.setHeader('cache-control', 'private, no-store');
  res.status(200).json(report);
});

deepScanRequestsRouter.get('/runs/:runId/report.sarif', requireAuth(), requireOrg, requirePermission('publicscan.view'), async (req, res) => {
  const { org } = tenant(req);
  const runId = assertUuid(req.params.runId, 'Assessment run');
  const { run, input } = await loadAssessmentReportInput(runId, org.id);
  const report = buildAssessmentSarifReport(input);
  res.setHeader('content-type', 'application/sarif+json');
  res.setHeader('content-disposition', `attachment; filename="paymentproof-assessment-${run.id}.sarif"`);
  res.setHeader('cache-control', 'private, no-store');
  res.status(200).json(report);
});

deepScanRequestsRouter.get('/runs/:runId/callbacks', requireAuth(), requireOrg, requirePermission('publicscan.view'), async (req, res) => {
  const { org } = tenant(req);
  const runId = assertUuid(req.params.runId, 'Assessment run');
  const rows = await prisma.$queryRawUnsafe<Array<{ results: unknown }>>(
    'SELECT "results" FROM "DeepScanRun" WHERE "id"=$1::uuid AND "organizationId"=$2::uuid LIMIT 1',
    runId, org.id,
  );
  const run = rows[0];
  if (!run) throw notFound('Assessment run');
  const result = run.results && typeof run.results === 'object' ? run.results as Record<string, unknown> : {};
  const ids = Array.isArray(result.callbackIds) ? result.callbackIds.filter((id): id is string => typeof id === 'string') : [];
  if (!ids.length) return res.json({ items: [] });
  const items = await prisma.ssrfCallbackToken.findMany({
    where: { id: { in: ids }, organizationId: org.id },
    select: { id: true, hitCount: true, firstSeenAt: true, lastSeenAt: true, expiresAt: true, lastMethod: true },
    orderBy: { createdAt: 'asc' },
  });
  res.json({ items });
});

deepScanRequestsRouter.get('/:id/runs', requireAuth(), requireOrg, requirePermission('publicscan.view'), async (req, res) => {
  const { org } = tenant(req);
  const requestId = assertUuid(req.params.id, 'Deep scan request');
  const owned = await prisma.$queryRawUnsafe<Array<{ id: string }>>(
    'SELECT "id" FROM "DeepScanRequest" WHERE "id"=$1::uuid AND "organizationId"=$2::uuid LIMIT 1', requestId, org.id,
  );
  if (!owned[0]) throw notFound('Deep scan request');
  const runs = await prisma.$queryRawUnsafe<Array<Record<string, unknown>>>(
    'SELECT "id","status","results","error","startedAt","completedAt","retestOfRunId" FROM "DeepScanRun" WHERE "requestId"=$1::uuid AND "organizationId"=$2::uuid ORDER BY "startedAt" DESC LIMIT 50',
    requestId, org.id,
  );
  res.json({ items: runs });
});

deepScanRequestsRouter.post('/runs/:runId/retest', publicScanLimiter, requireAuth(), requireOrg, requirePermission('publicscan.create'), async (req, res) => {
  const { org } = tenant(req);
  const runId = assertUuid(req.params.runId, 'Previous assessment run');
  const previousRuns = await prisma.$queryRawUnsafe<Array<{ id: string; requestId: string; status: string; results: unknown }>>(
    'SELECT "id","requestId","status","results" FROM "DeepScanRun" WHERE "id"=$1::uuid AND "organizationId"=$2::uuid LIMIT 1',
    runId, org.id,
  );
  const previous = previousRuns[0];
  if (!previous) throw notFound('Previous assessment run');
  if (previous.status !== 'COMPLETED') {
    throw unprocessable('RETEST_REQUIRES_COMPLETED_RUN', 'Only a completed assessment can be retested');
  }
  const previousResults = previous.results && typeof previous.results === 'object' ? previous.results as Record<string, unknown> : {};
  if (previousResults.module !== 'deep_security_assessment') {
    throw unprocessable('RETEST_MODULE_MISMATCH', 'Use the module-specific retest control for API and database metadata assessments');
  }
  const requests = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'SELECT * FROM "DeepScanRequest" WHERE "id"=$1::uuid AND "organizationId"=$2::uuid LIMIT 1',
    previous.requestId, org.id,
  );
  const request = requests[0];
  if (!request || request.status !== 'APPROVED' || !request.expiresAt || new Date(request.expiresAt) <= new Date()) {
    throw unprocessable('DEEP_SCAN_ACCESS_INACTIVE', 'Retesting requires current, unexpired administrator approval');
  }
  if (!request.approvedModules?.some((module) => ['SQL_INJECTION_SAFE', 'XSS_REFLECTION_SAFE', 'SSRF_CALLBACK_SAFE'].includes(module))) {
    throw unprocessable('MODULE_NOT_APPROVED', 'No supported active verification module remains approved');
  }
  const id = randomUUID();
  const queued = await prisma.$queryRawUnsafe<Array<{ id: string }>>(
    'INSERT INTO "DeepScanRun" ("id","requestId","organizationId","status","retestOfRunId") VALUES ($1::uuid,$2::uuid,$3::uuid,\'QUEUED\',$4::uuid) ON CONFLICT DO NOTHING RETURNING "id"',
    id, request.id, org.id, previous.id,
  );
  if (!queued[0]) throw unprocessable('DEEP_SCAN_ALREADY_RUNNING', 'A scan is already queued or running for this request');
  await audit(req, {
    action: 'deepscan.retest.queued',
    entityType: 'DeepScanRun',
    entityId: id,
    metadata: { requestId: request.id, retestOfRunId: previous.id, websiteHost: request.websiteHost },
  });
  res.status(202).json({ run: { id, status: 'QUEUED', retestOfRunId: previous.id } });
});

const databaseMetadataConfigSchema = z.object({
  connectionString: z.string().min(20).max(4096).startsWith('postgres'),
});

deepScanRequestsRouter.post('/:id/database-metadata-config', requireAuth(), requireOrg, requirePermission('publicscan.create'), requireMfa, async (req, res) => {
  const { org } = tenant(req);
  const requestId = assertUuid(req.params.id, 'Deep scan request');
  const input = parse(databaseMetadataConfigSchema, req.body);
  const requests = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'SELECT * FROM "DeepScanRequest" WHERE "id"=$1::uuid AND "organizationId"=$2::uuid LIMIT 1',
    requestId, org.id,
  );
  const request = requests[0];
  if (!request) throw notFound('Deep scan request');
  if (request.status !== 'APPROVED' || !request.expiresAt || new Date(request.expiresAt) <= new Date() || !request.approvedModules?.includes('DATABASE_METADATA')) {
    throw unprocessable('DATABASE_METADATA_NOT_APPROVED', 'Database metadata review requires current explicit administrator approval');
  }
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(input.connectionString);
  } catch {
    throw unprocessable('INVALID_DATABASE_URL', 'Database connection string is not a valid PostgreSQL URL');
  }
  if (parsedUrl.protocol !== 'postgresql:' && parsedUrl.protocol !== 'postgres:') throw unprocessable('INVALID_DATABASE_URL', 'Only PostgreSQL connection strings are accepted');
  const allowedHosts = config().DB_METADATA_ALLOWED_HOSTS;
  const databaseHostPort = parsedUrl.hostname.toLowerCase() + ':' + (parsedUrl.port || '5432');
  if (!allowedHosts.includes(databaseHostPort)) throw unprocessable('DATABASE_HOST_NOT_ALLOWED', 'Database host and port are not in the operator allowlist');
  if (!['require', 'verify-ca', 'verify-full'].includes(parsedUrl.searchParams.get('sslmode') ?? '')) {
    throw unprocessable('DATABASE_TLS_REQUIRED', 'Connection string must include sslmode=require or stronger');
  }
  const aad = `integration:${org.id}:DATABASE_METADATA_READONLY`;
  const configEnc = new SecretBox(config().DATA_ENCRYPTION_KEY).encrypt(JSON.stringify({ connectionString: input.connectionString }), aad);
  const existing = await prisma.integration.findFirst({ where: { organizationId: org.id, type: 'DATABASE_METADATA_READONLY' } });
  const integration = existing
    ? await prisma.integration.update({ where: { id: existing.id }, data: { configEnc, name: 'Read-only database metadata connector' } })
    : await prisma.integration.create({ data: { organizationId: org.id, type: 'DATABASE_METADATA_READONLY', name: 'Read-only database metadata connector', configEnc } });
  await audit(req, { action: 'deepscan.database_metadata.configured', entityType: 'Integration', entityId: integration.id, organizationId: org.id, metadata: { host: databaseHostPort, encryptedAtRest: true, tlsRequired: true } });
  res.status(204).end();
});

deepScanRequestsRouter.post('/:id/database-metadata-review', publicScanLimiter, requireAuth(), requireOrg, requirePermission('publicscan.create'), async (req, res) => {
  const { org } = tenant(req);
  const requestId = assertUuid(req.params.id, 'Deep scan request');
  const { retestOfRunId } = parse(z.object({ retestOfRunId: z.uuid().optional() }), req.body ?? {});
  const requests = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'SELECT * FROM "DeepScanRequest" WHERE "id"=$1::uuid AND "organizationId"=$2::uuid LIMIT 1',
    requestId, org.id,
  );
  const request = requests[0];
  if (!request) throw notFound('Deep scan request');
  if (request.status !== 'APPROVED' || !request.expiresAt || new Date(request.expiresAt) <= new Date() || !request.approvedModules?.includes('DATABASE_METADATA')) {
    throw unprocessable('DATABASE_METADATA_NOT_APPROVED', 'Database metadata review requires current explicit administrator approval');
  }
  const integration = await prisma.integration.findFirst({ where: { organizationId: org.id, type: 'DATABASE_METADATA_READONLY' } });
  if (!integration) throw unprocessable('DATABASE_CONNECTOR_NOT_CONFIGURED', 'Configure an allow-listed TLS read-only PostgreSQL connection first');
  const aad = `integration:${org.id}:DATABASE_METADATA_READONLY`;
  const stored = JSON.parse(new SecretBox(config().DATA_ENCRYPTION_KEY).decrypt(integration.configEnc, aad)) as { connectionString: string };
  const parent = await loadRetestParent(retestOfRunId, request.id, org.id, 'database_metadata_readonly');
  let results: Awaited<ReturnType<typeof runDatabaseMetadataReview>>;
  try {
    results = await runDatabaseMetadataReview(stored.connectionString);
  } catch (error) {
    if (error instanceof AppError) throw error;
    throw unprocessable('DATABASE_METADATA_REVIEW_FAILED', error instanceof Error ? error.message : 'Database metadata review could not be completed');
  }
  const findingDelta = parent ? calculateFindingDelta(results.findings, parent.results) : undefined;
  const runId = randomUUID();
  const storedResults = { module: results.module, summary: results.summary, scopeNote: results.scopeNote, testedParameters: results.tableCount, requestsSent: 0, tested: [], findings: results.findings, database: results.database, roleCount: results.roleCount, tableCount: results.tableCount, extensionCount: results.extensionCount, settings: results.settings, ...(findingDelta ? { findingDelta } : {}) };
  await prisma.$executeRawUnsafe(
    'INSERT INTO "DeepScanRun" ("id","requestId","organizationId","status","results","retestOfRunId","startedAt","completedAt") VALUES ($1::uuid,$2::uuid,$3::uuid,\'COMPLETED\',$4::jsonb,$5::uuid,NOW(),NOW())',
    runId, request.id, org.id, JSON.stringify(storedResults), parent?.id ?? null,
  );
  await audit(req, { action: 'deepscan.database_metadata.completed', entityType: 'DeepScanRun', entityId: runId, organizationId: org.id, metadata: { requestId: request.id, retestOfRunId: parent?.id ?? null, findings: results.findings.length, tablesReviewed: results.tableCount, roleCount: results.roleCount, readOnly: true } });
  res.json({ run: { id: runId, retestOfRunId: parent?.id ?? null, module: results.module, completedAt: new Date().toISOString(), results: storedResults } });
});

const apiAuthzTestSchema = z.object({
  retestOfRunId: z.uuid().optional(),
  unauthenticatedPath: z.string().trim().min(1).max(500).refine((v) => v.startsWith('/') && !v.startsWith('//')),
  ownerResourcePath: z.string().trim().min(1).max(500).refine((v) => v.startsWith('/') && !v.startsWith('//')),
  crossTenantResourcePath: z.string().trim().min(1).max(500).refine((v) => v.startsWith('/') && !v.startsWith('//')),
  ownerBearerToken: z.string().min(10).max(4096),
  otherTenantBearerToken: z.string().min(10).max(4096),
});

deepScanRequestsRouter.post('/:id/api-authz-test', publicScanLimiter, requireAuth(), requireOrg, requirePermission('publicscan.create'), async (req, res) => {
  const { org } = tenant(req);
  const requestId = assertUuid(req.params.id, 'Deep scan request');
  const input = parse(apiAuthzTestSchema, req.body);
  const rows = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'SELECT * FROM "DeepScanRequest" WHERE "id"=$1::uuid AND "organizationId"=$2::uuid LIMIT 1',
    requestId, org.id,
  );
  const request = rows[0];
  if (!request) throw notFound('Deep scan request');
  if (request.status !== 'APPROVED' || !request.expiresAt || new Date(request.expiresAt) <= new Date()) {
    throw unprocessable('DEEP_SCAN_ACCESS_INACTIVE', 'API authorization testing requires current, unexpired administrator approval');
  }
  if (!request.approvedModules?.includes('API_SECURITY')) {
    throw unprocessable('MODULE_NOT_APPROVED', 'API_SECURITY was not included in the approved modules');
  }
  const { retestOfRunId, ...credentials } = input;
  const parent = await loadRetestParent(retestOfRunId, request.id, org.id, 'api_authz_read_only');
  let rawResults: Awaited<ReturnType<typeof runReadOnlyApiAuthorizationChecks>>;
  try {
    rawResults = await runReadOnlyApiAuthorizationChecks({
      baseUrl: request.websiteUrl,
      approvedScope: request.approvedScope ?? [request.websiteHost],
      ...credentials,
    });
  } catch (error) {
    if (error instanceof AppError) throw error;
    throw unprocessable('API_AUTHZ_TEST_FAILED', error instanceof Error ? error.message : 'API authorization check could not reach the approved website');
  }
  const findingDelta = parent ? calculateFindingDelta(rawResults.findings, parent.results) : undefined;
  const results = { ...rawResults, ...(findingDelta ? { findingDelta } : {}) };
  const runId = randomUUID();
  await prisma.$executeRawUnsafe(
    'INSERT INTO "DeepScanRun" ("id","requestId","organizationId","status","results","retestOfRunId","startedAt","completedAt") VALUES ($1::uuid,$2::uuid,$3::uuid,\'COMPLETED\',$4::jsonb,$5::uuid,NOW(),NOW())',
    runId, request.id, org.id, JSON.stringify(results), parent?.id ?? null,
  );
  await audit(req, {
    action: 'deepscan.api_authz.completed',
    entityType: 'DeepScanRun',
    entityId: runId,
    organizationId: org.id,
    metadata: { requestId: request.id, retestOfRunId: parent?.id ?? null, tested: results.tested.length, requestsSent: results.requestsSent, findingCount: results.findings.length, credentialsPersisted: false },
  });
  res.json({ run: { id: runId, retestOfRunId: parent?.id ?? null, module: results.module, syntheticOnly: false, completedAt: new Date().toISOString(), summary: { total: results.tested.length, findings: results.findings.length }, results } });
});

deepScanRequestsRouter.post('/:id/run', publicScanLimiter, requireAuth(), requireOrg, requirePermission('publicscan.create'), async (req, res) => {
  const { org } = tenant(req);
  const requestId = assertUuid(req.params.id, 'Deep scan request');
  const requests = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'SELECT * FROM "DeepScanRequest" WHERE "id"=$1::uuid AND "organizationId"=$2::uuid LIMIT 1', requestId, org.id,
  );
  const request = requests[0];
  if (!request) throw notFound('Deep scan request');
  if (request.status !== 'APPROVED' || !request.expiresAt || new Date(request.expiresAt) <= new Date()) {
    throw unprocessable('DEEP_SCAN_ACCESS_INACTIVE', 'This request is not approved or its access window has expired');
  }
  if (!request.approvedModules?.some((module) => [...IMPLEMENTED_DEEP_SCAN_MODULES].includes(module))) {
    throw unprocessable('MODULE_NOT_APPROVED', 'No supported verification module was included in the approved modules');
  }

  // The partial unique index and ON CONFLICT make this safe under concurrent
  // requests and across multiple API instances.
  const id = randomUUID();
  const queued = await prisma.$queryRawUnsafe<Array<{ id: string }>>(
    'INSERT INTO "DeepScanRun" ("id","requestId","organizationId","status") VALUES ($1::uuid,$2::uuid,$3::uuid,\'QUEUED\') ON CONFLICT DO NOTHING RETURNING "id"',
    id, request.id, org.id,
  );
  if (!queued[0]) {
    throw unprocessable('DEEP_SCAN_ALREADY_RUNNING', 'A scan is already queued or running for this request');
  }
  await audit(req, { action: 'deepscan.run.queued', entityType: 'DeepScanRun', entityId: id, metadata: { requestId: request.id, websiteHost: request.websiteHost } });
  res.status(202).json({ run: { id, status: 'QUEUED' } });
});

function extractDiscoveredEndpoints(modulesValue: unknown): string[] {
  if (!Array.isArray(modulesValue)) return [];
  const found = new Set<string>();
  const addPath = (raw: unknown) => {
    if (typeof raw !== 'string') return;
    const trimmed = raw.trim();
    if (!trimmed) return;
    if (trimmed.startsWith('/')) {
      found.add(trimmed.split('?')[0]!);
    } else if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
      try {
        const u = new URL(trimmed);
        if (u.pathname.startsWith('/')) found.add(u.pathname);
      } catch { /* ignore */ }
    }
  };
  for (const mod of modulesValue) {
    if (!mod || typeof mod !== 'object') continue;
    const data = (mod as { data?: unknown }).data;
    if (!data || typeof data !== 'object') continue;
    const apiDiscovery = (data as { apiDiscovery?: unknown }).apiDiscovery;
    if (Array.isArray(apiDiscovery)) {
      for (const entry of apiDiscovery) {
        if (entry && typeof entry === 'object') addPath((entry as { endpoint?: unknown }).endpoint);
      }
    }
    const surfaceRoutes = (data as { discoveredApiRoutes?: unknown }).discoveredApiRoutes;
    if (Array.isArray(surfaceRoutes)) {
      for (const route of surfaceRoutes) addPath(route);
    }
  }
  return [...found].slice(0, 30);
}

deepScanRequestsRouter.get('/admin', requireAuth(), requirePlatformAdmin, async (_req, res) => {
  const rows = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'SELECT d.*,o."name" AS "organizationName" FROM "DeepScanRequest" d JOIN "Organization" o ON o."id"=d."organizationId" ORDER BY CASE WHEN d."status"=\'PENDING_REVIEW\' THEN 0 ELSE 1 END,d."createdAt" DESC LIMIT 200',
  );
  const configs = rows.length
    ? await prisma.websiteSecurityConfig.findMany({ where: { requestId: { in: rows.map((r) => r.id) } } })
    : [];
  const passiveIds = configs.map((c) => c.passiveScanId).filter((id): id is string => Boolean(id));
  const passiveScans = passiveIds.length
    ? await prisma.publicScan.findMany({
        where: { id: { in: passiveIds } },
        select: { id: true, status: true, overallRiskScore: true, completedAt: true, error: true, modules: true },
      })
    : [];
  const hosts = [...new Set(rows.map((r) => r.websiteHost))];
  const fallbackScans = hosts.length
    ? await prisma.publicScan.findMany({
        where: { host: { in: hosts }, status: 'COMPLETED' },
        orderBy: { completedAt: 'desc' },
        take: 100,
        select: { id: true, organizationId: true, host: true, status: true, overallRiskScore: true, completedAt: true, error: true, modules: true },
      })
    : [];
  const cfgByReq = new Map(configs.map((c) => [c.requestId, c]));
  const scanById = new Map(passiveScans.map((s) => [s.id, s]));
  const runRows = rows.length
    ? await prisma.deepScanRun.findMany({
        where: { requestId: { in: rows.map((r) => r.id) } },
        orderBy: { startedAt: 'desc' },
        take: 400,
        select: { id: true, requestId: true, status: true, startedAt: true, completedAt: true, error: true, results: true },
      })
    : [];
  const latestRunByReq = new Map<string, (typeof runRows)[number]>();
  for (const runRow of runRows) {
    if (!latestRunByReq.has(runRow.requestId)) latestRunByReq.set(runRow.requestId, runRow);
  }
  res.json({
    items: rows.map((row) => {
      const cfg = cfgByReq.get(row.id);
      const linkedScan = cfg?.passiveScanId ? scanById.get(cfg.passiveScanId) ?? null : null;
      const fallback = !linkedScan
        ? fallbackScans.find((s) => s.organizationId === row.organizationId && s.host === row.websiteHost) ?? null
        : null;
      const passiveScan = linkedScan ?? fallback;
      const latestRun = latestRunByReq.get(row.id) ?? null;
      const runEndpoints = latestRun?.results && typeof latestRun.results === 'object' && Array.isArray((latestRun.results as { discoveredApiEndpoints?: unknown[] }).discoveredApiEndpoints)
        ? ((latestRun.results as { discoveredApiEndpoints: unknown[] }).discoveredApiEndpoints).filter((x): x is string => typeof x === 'string')
        : [];
      const scanEndpoints = passiveScan ? extractDiscoveredEndpoints(passiveScan.modules) : [];
      const discoveredApiEndpoints = [...new Set([...scanEndpoints, ...runEndpoints])].slice(0, 30);
      return {
        ...row,
        discoveredApiEndpoints,
        latestRun,
        securityConfig: cfg ? { ...serializeMaskedWebsiteConfig(cfg), ...extraModuleFlags(row), runMode: effectiveRunMode(row.approvedModules), fullTierModules: fullTierModules(row.approvedModules) } : {
          ...extraModuleFlags(row),
          runMode: effectiveRunMode(row.approvedModules),
          fullTierModules: fullTierModules(row.approvedModules),
          requestId: row.id,
          passiveScanId: null,
          sqlInjectionEnabled: Boolean(row.approvedModules?.includes('SQL_INJECTION_SAFE')),
          xssReflectionEnabled: Boolean(row.approvedModules?.includes('XSS_REFLECTION_SAFE')),
          ssrfCallbackEnabled: Boolean(row.approvedModules?.includes('SSRF_CALLBACK_SAFE')),
          apiAuthzEnabled: Boolean(row.approvedModules?.includes('API_SECURITY')),
          databaseMetadataEnabled: Boolean(row.approvedModules?.includes('DATABASE_METADATA')),
          paymentPriceIntegrityEnabled: Boolean(row.approvedModules?.includes('PAYMENT_PRICE_INTEGRITY')),
          approvedScope: row.approvedScope ?? [row.websiteHost],
          dbConnectionTimeoutMs: 5000,
          ssrfCallbackServiceConfigured: Boolean(config().SSRF_CALLBACK_BASE_URL),
          apiAuthz: { configured: false },
          dbMetadata: { configured: false, timeoutMs: 5000 },
        },
        passiveScan: passiveScan
          ? {
              id: passiveScan.id,
              status: passiveScan.status,
              overallRiskScore: passiveScan.overallRiskScore,
              completedAt: passiveScan.completedAt,
              error: passiveScan.error,
            }
          : null,
      };
    }),
  });
});

/** Tags that have no WebsiteSecurityConfig column; their state lives in the request's module lists. */
function extraModuleFlags(row: { approvedModules?: unknown; requestedModules?: unknown }) {
  const approved = Array.isArray(row.approvedModules) ? (row.approvedModules as unknown[]) : [];
  const requested = Array.isArray(row.requestedModules) ? (row.requestedModules as unknown[]) : [];
  const active = approved.length > 0 ? approved : requested;
  return {
    tokenCapabilityEnabled: active.includes('TOKEN_API_CAPABILITY'),
    domXssEnabled: active.includes('DOM_XSS_BROWSER'),
    csrfActiveEnabled: active.includes('CSRF_ACTIVE_SAFE'),
    openRedirectActiveEnabled: active.includes('OPEN_REDIRECT_ACTIVE_SAFE'),
    injectionProbesEnabled: active.includes('INJECTION_PROBES_SAFE'),
    xxeProbeEnabled: active.includes('XXE_PROBE_SAFE'),
    fileUploadProbeEnabled: active.includes('FILE_UPLOAD_PROBE_SAFE'),
    mutatingAuthzTestsEnabled: active.includes('MUTATING_AUTHZ_TESTS'),
    passwordResetChecksEnabled: active.includes('PASSWORD_RESET_CHECKS_SAFE'),
    webhookSecurityTestsEnabled: active.includes('PAYMENT_WEBHOOK_SECURITY_TESTS'),
    couponAbuseTestEnabled: active.includes('PAYMENT_COUPON_ABUSE_TEST'),
    raceConditionTestEnabled: active.includes('PAYMENT_RACE_CONDITION_TEST'),
    graphqlAuthzTestsEnabled: active.includes('API_GRAPHQL_AUTHZ_TESTS'),
    rateLimitProbeEnabled: active.includes('API_RATE_LIMIT_PROBE_SAFE'),
    sriCheckEnabled: active.includes('SRI_CHECK_SAFE'),
    scriptChangeMonitorEnabled: active.includes('SCRIPT_CHANGE_MONITOR_SAFE'),
    dependencyCveCheckEnabled: active.includes('DEPENDENCY_CVE_CHECK_SAFE'),
    techFingerprintEnabled: active.includes('TECH_FINGERPRINT_SAFE'),
    subdomainEnumEnabled: active.includes('SUBDOMAIN_ENUM_SAFE'),
    storedXssEnabled: active.includes('STORED_XSS_SAFE'),
    clickjackingActiveEnabled: active.includes('CLICKJACKING_ACTIVE_SAFE'),
    refundAbuseTestEnabled: active.includes('PAYMENT_REFUND_ABUSE_TEST'),
    workflowBypassTestEnabled: active.includes('WORKFLOW_BYPASS_TEST'),
  };
}

const adminConfigSchema = z.object({
  sqlInjectionEnabled: z.boolean(),
  xssReflectionEnabled: z.boolean(),
  ssrfCallbackEnabled: z.boolean(),
  apiAuthzEnabled: z.boolean(),
  databaseMetadataEnabled: z.boolean(),
  paymentPriceIntegrityEnabled: z.boolean().optional(),
  tokenCapabilityEnabled: z.boolean().optional(),
  domXssEnabled: z.boolean().optional(),
  csrfActiveEnabled: z.boolean().optional(),
  openRedirectActiveEnabled: z.boolean().optional(),
  injectionProbesEnabled: z.boolean().optional(),
  xxeProbeEnabled: z.boolean().optional(),
  fileUploadProbeEnabled: z.boolean().optional(),
  mutatingAuthzTestsEnabled: z.boolean().optional(),
  passwordResetChecksEnabled: z.boolean().optional(),
  webhookSecurityTestsEnabled: z.boolean().optional(),
  couponAbuseTestEnabled: z.boolean().optional(),
  raceConditionTestEnabled: z.boolean().optional(),
  graphqlAuthzTestsEnabled: z.boolean().optional(),
  rateLimitProbeEnabled: z.boolean().optional(),
  sriCheckEnabled: z.boolean().optional(),
  scriptChangeMonitorEnabled: z.boolean().optional(),
  dependencyCveCheckEnabled: z.boolean().optional(),
  techFingerprintEnabled: z.boolean().optional(),
  subdomainEnumEnabled: z.boolean().optional(),
  storedXssEnabled: z.boolean().optional(),
  clickjackingActiveEnabled: z.boolean().optional(),
  refundAbuseTestEnabled: z.boolean().optional(),
  workflowBypassTestEnabled: z.boolean().optional(),
  // Dedicated, admin-only, MFA-gated confirmation that this specific website
  // is a non-production environment whose owner authorized active cart
  // quantity/price/discount tampering probes. Setting this true is what also
  // adds the PAYMENT_ACTIVE_TAMPERING module tag below; the worker separately
  // re-checks this exact column (not just the module tag) before running any
  // active probe.
  activeTamperingAuthorized: z.boolean().optional(),
  // Same two-flag pattern as activeTamperingAuthorized above, but for the
  // mutating authorization-boundary tests (cross-tenant write, mass
  // assignment, privilege escalation, BFLA) against the synthetic Account
  // A/B test identities.
  mutatingAuthzTestsAuthorized: z.boolean().optional(),
  approvedScope: z.array(z.string().trim().min(1).max(253)).min(1).max(20).optional(),
  dbConnectionTimeoutMs: z.number().int().min(1000).max(15000).optional(),
  companyName: z.string().trim().min(2).max(200).optional(),
  contactName: z.string().trim().min(2).max(150).optional(),
  contactEmail: z.email().trim().toLowerCase().max(254).optional(),
  documentReference: z.string().trim().max(500).optional(),
});

deepScanRequestsRouter.get('/admin/:id/config', requireAuth(), requirePlatformAdmin, requireMfa, async (req, res) => {
  const requestId = assertUuid(req.params.id, 'Deep scan request');
  const found = await prisma.deepScanRequest.findUnique({ where: { id: requestId } });
  if (!found) throw notFound('Deep scan request');
  const cfg = await ensureWebsiteSecurityConfig(found.id, found.organizationId, [found.websiteHost]);
  res.json({ config: { ...serializeMaskedWebsiteConfig(cfg), ...extraModuleFlags(found), runMode: effectiveRunMode(found.approvedModules), fullTierModules: fullTierModules(found.approvedModules) } });
});

deepScanRequestsRouter.put('/admin/:id/config', requireAuth(), requirePlatformAdmin, requireMfa, async (req, res) => {
  const user = platformUser(req);
  const requestId = assertUuid(req.params.id, 'Deep scan request');
  const input = parse(adminConfigSchema, req.body);
  const found = await prisma.deepScanRequest.findUnique({ where: { id: requestId } });
  if (!found) throw notFound('Deep scan request');
  const scope = adminApprovedScope(input.approvedScope ?? [found.websiteHost], found.websiteHost);
  if (!scope.includes(found.websiteHost)) throw unprocessable('SCOPE_REQUIRED', 'Approved scope must include the website host');
  await ensureWebsiteSecurityConfig(found.id, found.organizationId, scope);
  const updated = await prisma.websiteSecurityConfig.update({
    where: { requestId: found.id },
    data: {
      sqlInjectionEnabled: input.sqlInjectionEnabled,
      xssReflectionEnabled: input.xssReflectionEnabled,
      ssrfCallbackEnabled: input.ssrfCallbackEnabled,
      apiAuthzEnabled: input.apiAuthzEnabled,
      databaseMetadataEnabled: input.databaseMetadataEnabled,
      ...(input.paymentPriceIntegrityEnabled !== undefined ? { paymentPriceIntegrityEnabled: input.paymentPriceIntegrityEnabled } : {}),
      ...(input.activeTamperingAuthorized !== undefined ? { activeTamperingAuthorized: input.activeTamperingAuthorized } : {}),
      ...(input.mutatingAuthzTestsAuthorized !== undefined ? { mutatingAuthzTestsAuthorized: input.mutatingAuthzTestsAuthorized } : {}),
      approvedScope: scope,
      ...(input.dbConnectionTimeoutMs ? { dbConnectionTimeoutMs: input.dbConnectionTimeoutMs } : {}),
      updatedById: user.id,
    },
  });
  const modulesList = [
    'PASSIVE_WEBSITE_SCAN',
    ...(updated.sqlInjectionEnabled ? ['SQL_INJECTION_SAFE'] : []),
    ...(updated.xssReflectionEnabled ? ['XSS_REFLECTION_SAFE'] : []),
    ...(updated.ssrfCallbackEnabled ? ['SSRF_CALLBACK_SAFE'] : []),
    ...(updated.apiAuthzEnabled ? ['API_SECURITY'] : []),
    ...(updated.databaseMetadataEnabled ? ['DATABASE_METADATA'] : []),
    ...(updated.paymentPriceIntegrityEnabled ? ['PAYMENT_PRICE_INTEGRITY'] : []),
    ...(updated.activeTamperingAuthorized ? ['PAYMENT_ACTIVE_TAMPERING'] : []),
    ...(updated.mutatingAuthzTestsAuthorized ? ['MUTATING_AUTHZ_TESTS'] : []),
    // Tags without a config column: take the submitted flag, else keep the current state.
    ...(input.tokenCapabilityEnabled ?? extraModuleFlags(found).tokenCapabilityEnabled ? ['TOKEN_API_CAPABILITY'] : []),
    ...(input.domXssEnabled ?? extraModuleFlags(found).domXssEnabled ? ['DOM_XSS_BROWSER'] : []),
    ...(input.csrfActiveEnabled ?? extraModuleFlags(found).csrfActiveEnabled ? ['CSRF_ACTIVE_SAFE'] : []),
    ...(input.openRedirectActiveEnabled ?? extraModuleFlags(found).openRedirectActiveEnabled ? ['OPEN_REDIRECT_ACTIVE_SAFE'] : []),
    ...(input.injectionProbesEnabled ?? extraModuleFlags(found).injectionProbesEnabled ? ['INJECTION_PROBES_SAFE'] : []),
    ...(input.xxeProbeEnabled ?? extraModuleFlags(found).xxeProbeEnabled ? ['XXE_PROBE_SAFE'] : []),
    ...(input.fileUploadProbeEnabled ?? extraModuleFlags(found).fileUploadProbeEnabled ? ['FILE_UPLOAD_PROBE_SAFE'] : []),
    ...(input.passwordResetChecksEnabled ?? extraModuleFlags(found).passwordResetChecksEnabled ? ['PASSWORD_RESET_CHECKS_SAFE'] : []),
    ...(input.webhookSecurityTestsEnabled ?? extraModuleFlags(found).webhookSecurityTestsEnabled ? ['PAYMENT_WEBHOOK_SECURITY_TESTS'] : []),
    ...(input.couponAbuseTestEnabled ?? extraModuleFlags(found).couponAbuseTestEnabled ? ['PAYMENT_COUPON_ABUSE_TEST'] : []),
    ...(input.raceConditionTestEnabled ?? extraModuleFlags(found).raceConditionTestEnabled ? ['PAYMENT_RACE_CONDITION_TEST'] : []),
    ...(input.graphqlAuthzTestsEnabled ?? extraModuleFlags(found).graphqlAuthzTestsEnabled ? ['API_GRAPHQL_AUTHZ_TESTS'] : []),
    ...(input.rateLimitProbeEnabled ?? extraModuleFlags(found).rateLimitProbeEnabled ? ['API_RATE_LIMIT_PROBE_SAFE'] : []),
    ...(input.sriCheckEnabled ?? extraModuleFlags(found).sriCheckEnabled ? ['SRI_CHECK_SAFE'] : []),
    ...(input.scriptChangeMonitorEnabled ?? extraModuleFlags(found).scriptChangeMonitorEnabled ? ['SCRIPT_CHANGE_MONITOR_SAFE'] : []),
    ...(input.dependencyCveCheckEnabled ?? extraModuleFlags(found).dependencyCveCheckEnabled ? ['DEPENDENCY_CVE_CHECK_SAFE'] : []),
    ...(input.techFingerprintEnabled ?? extraModuleFlags(found).techFingerprintEnabled ? ['TECH_FINGERPRINT_SAFE'] : []),
    ...(input.subdomainEnumEnabled ?? extraModuleFlags(found).subdomainEnumEnabled ? ['SUBDOMAIN_ENUM_SAFE'] : []),
    ...(input.storedXssEnabled ?? extraModuleFlags(found).storedXssEnabled ? ['STORED_XSS_SAFE'] : []),
    ...(input.clickjackingActiveEnabled ?? extraModuleFlags(found).clickjackingActiveEnabled ? ['CLICKJACKING_ACTIVE_SAFE'] : []),
    ...(input.refundAbuseTestEnabled ?? extraModuleFlags(found).refundAbuseTestEnabled ? ['PAYMENT_REFUND_ABUSE_TEST'] : []),
    ...(input.workflowBypassTestEnabled ?? extraModuleFlags(found).workflowBypassTestEnabled ? ['WORKFLOW_BYPASS_TEST'] : []),
  ];
  await prisma.deepScanRequest.update({
    where: { id: found.id },
    data: {
      requestedModules: modulesList,
      ...(input.companyName ? { companyName: input.companyName } : {}),
      ...(input.contactName ? { contactName: input.contactName } : {}),
      ...(input.contactEmail ? { contactEmail: input.contactEmail } : {}),
      ...(input.documentReference !== undefined ? { documentReference: input.documentReference || null } : {}),
      ...(found.status === 'APPROVED' ? { approvedModules: modulesList, approvedScope: scope } : {}),
    },
  });
  await audit(req, {
    action: 'deepscan.admin_config_updated',
    entityType: 'WebsiteSecurityConfig',
    entityId: updated.id,
    organizationId: found.organizationId,
    metadata: { requestId: found.id, modulesList, approvedScope: scope },
  });
  res.json({ config: { ...serializeMaskedWebsiteConfig(updated), ...extraModuleFlags({ approvedModules: modulesList, requestedModules: modulesList }), runMode: effectiveRunMode(modulesList), fullTierModules: fullTierModules(modulesList) } });
});

const optionalApiPath = z
  .string()
  .trim()
  .max(500)
  .refine(
    (v) => v === '' || (v.startsWith('/') && !v.startsWith('//')) || /^https?:\/\/[^\s/$.?#].[^\s]*$/i.test(v),
    'Path must start with / or be an http(s) URL in approved scope',
  )
  .optional()
  .transform((v) => v ?? '');

const adminApiCredsSchema = z.object({
  authType: z.enum(['BEARER', 'COOKIE', 'API_KEY', 'BASIC', 'SESSION_LOGIN']).default('BEARER'),
  unauthenticatedPath: optionalApiPath,
  ownerResourcePath: optionalApiPath,
  crossTenantResourcePath: optionalApiPath,
  endpoints: z.array(z.string().trim().min(1).max(500)).max(50).default([]),
  customHeaders: z.record(z.string().trim().min(1).max(100), z.string().trim().max(500)).optional(),
  accountAEmail: z.string().trim().max(254).optional(),
  accountAPassword: z.string().max(500).optional(),
  accountBEmail: z.string().trim().max(254).optional(),
  accountBPassword: z.string().max(500).optional(),
  ownerBearerToken: z.string().min(6).max(4096).optional(),
  otherTenantBearerToken: z.string().min(6).max(4096).optional(),
  // Generic auto-login: describe the target site's own login API once so a
  // fresh token is fetched automatically instead of pasted in by hand.
  loginPath: optionalApiPath,
  loginEmailField: z.string().trim().max(100).optional(),
  loginPasswordField: z.string().trim().max(100).optional(),
  loginExtraFields: z.record(z.string().trim().min(1).max(100), z.string().trim().max(500)).optional(),
  loginTokenJsonPath: z.string().trim().max(200).optional(),
  loginTokenHeaderName: z.string().trim().max(100).optional(),
  mutatingWriteMethod: z.enum(['POST', 'PUT', 'PATCH']).optional(),
  mutatingCanaryFieldName: z.string().trim().min(1).max(100).optional(),
  adminOnlyEndpointPath: optionalApiPath,
  passwordResetRequestPath: optionalApiPath,
  passwordResetEmailField: z.string().trim().min(1).max(100).optional(),
  webhookEndpointPath: optionalApiPath,
  webhookSignatureHeaderName: z.string().trim().min(1).max(100).optional(),
  couponApplyPath: optionalApiPath,
  couponTestCode: z.string().trim().min(1).max(200).optional(),
  couponCodeFieldName: z.string().trim().min(1).max(100).optional(),
  graphqlEndpointPath: optionalApiPath,
  graphqlCrossTenantOperation: z.string().trim().min(1).max(4000).optional(),
  graphqlCrossTenantOperationIsMutation: z.boolean().optional(),
  graphqlAdminOperation: z.string().trim().min(1).max(4000).optional(),
  graphqlAdminOperationIsMutation: z.boolean().optional(),
  storedXssSubmitPath: optionalApiPath,
  storedXssViewPath: optionalApiPath,
  storedXssFieldName: z.string().trim().min(1).max(100).optional(),
  sqlInjectionPostPath: optionalApiPath,
  sqlInjectionPostField: z.string().trim().min(1).max(100).optional(),
  refundRequestPath: optionalApiPath,
  refundTestOrderReference: z.string().trim().min(1).max(200).optional(),
  refundOrderFieldName: z.string().trim().min(1).max(100).optional(),
  refundAmountFieldName: z.string().trim().min(1).max(100).optional(),
  refundOrderTotal: z.number().nonnegative().max(1_000_000_000).optional(),
  workflowLaterStepPath: optionalApiPath,
  workflowLaterStepMethod: z.enum(['POST', 'PUT', 'PATCH']).optional(),
  workflowStepBodyTemplate: z.string().trim().min(1).max(4000).optional(),
});

deepScanRequestsRouter.put('/admin/:id/api-credentials', requireAuth(), requirePlatformAdmin, requireMfa, async (req, res) => {
  const user = platformUser(req);
  const requestId = assertUuid(req.params.id, 'Deep scan request');
  const input = parse(adminApiCredsSchema, req.body);
  const found = await prisma.deepScanRequest.findUnique({ where: { id: requestId } });
  if (!found) throw notFound('Deep scan request');
  const existingCfg = await ensureWebsiteSecurityConfig(found.id, found.organizationId, [found.websiteHost]);
  const prev = existingCfg.apiAuthzConfigured && existingCfg.apiAuthzConfigEnc
    ? decryptApiAuthzConfig(found.id, existingCfg.apiAuthzConfigEnc)
    : null;
  const ownerBearerToken = input.ownerBearerToken || prev?.ownerBearerToken;
  const otherTenantBearerToken = input.otherTenantBearerToken || prev?.otherTenantBearerToken;
  const loginPath = input.loginPath || prev?.loginPath;
  const hasBasicA = input.authType === 'BASIC' && Boolean((input.accountAEmail || prev?.accountAEmail) && (input.accountAPassword || prev?.accountAPassword));
  const hasSessionLoginA = input.authType === 'SESSION_LOGIN' && Boolean((input.accountAEmail || prev?.accountAEmail) && (input.accountAPassword || prev?.accountAPassword));
  if (!ownerBearerToken && !hasBasicA && !hasSessionLoginA) {
    throw unprocessable(
      'CREDENTIALS_REQUIRED',
      'At least Account A credentials are required: a token/cookie/API key, Basic email+password, or (for SESSION_LOGIN) a login path plus email+password',
    );
  }
  if (
    ownerBearerToken &&
    otherTenantBearerToken &&
    ownerBearerToken.replace(/^Bearer\s+/i, '').trim() === otherTenantBearerToken.replace(/^Bearer\s+/i, '').trim()
  ) {
    throw unprocessable('IDENTICAL_TOKENS', 'Account A and Account B tokens must belong to two distinct test accounts');
  }
  const apiAuthzConfigEnc = encryptApiAuthzConfig(found.id, {
    ...input,
    ownerBearerToken,
    otherTenantBearerToken,
    accountAPassword: input.accountAPassword || prev?.accountAPassword,
    accountBPassword: input.accountBPassword || prev?.accountBPassword,
    loginPath,
    loginEmailField: input.loginEmailField || prev?.loginEmailField,
    loginPasswordField: input.loginPasswordField || prev?.loginPasswordField,
    loginExtraFields: input.loginExtraFields || prev?.loginExtraFields,
    loginTokenJsonPath: input.loginTokenJsonPath || prev?.loginTokenJsonPath,
    loginTokenHeaderName: input.loginTokenHeaderName || prev?.loginTokenHeaderName,
    loginHeaders: prev?.loginHeaders,
    loginBodyTemplate: prev?.loginBodyTemplate,
    loginTokenUse: prev?.loginTokenUse,
    mutatingWriteMethod: input.mutatingWriteMethod || prev?.mutatingWriteMethod,
    mutatingCanaryFieldName: input.mutatingCanaryFieldName || prev?.mutatingCanaryFieldName,
    adminOnlyEndpointPath: input.adminOnlyEndpointPath || prev?.adminOnlyEndpointPath,
    passwordResetRequestPath: input.passwordResetRequestPath || prev?.passwordResetRequestPath,
    passwordResetEmailField: input.passwordResetEmailField || prev?.passwordResetEmailField,
    webhookEndpointPath: input.webhookEndpointPath || prev?.webhookEndpointPath,
    webhookSignatureHeaderName: input.webhookSignatureHeaderName || prev?.webhookSignatureHeaderName,
    couponApplyPath: input.couponApplyPath || prev?.couponApplyPath,
    couponTestCode: input.couponTestCode || prev?.couponTestCode,
    couponCodeFieldName: input.couponCodeFieldName || prev?.couponCodeFieldName,
    graphqlEndpointPath: input.graphqlEndpointPath || prev?.graphqlEndpointPath,
    graphqlCrossTenantOperation: input.graphqlCrossTenantOperation || prev?.graphqlCrossTenantOperation,
    graphqlCrossTenantOperationIsMutation: input.graphqlCrossTenantOperationIsMutation ?? prev?.graphqlCrossTenantOperationIsMutation,
    graphqlAdminOperation: input.graphqlAdminOperation || prev?.graphqlAdminOperation,
    graphqlAdminOperationIsMutation: input.graphqlAdminOperationIsMutation ?? prev?.graphqlAdminOperationIsMutation,
    storedXssSubmitPath: input.storedXssSubmitPath || prev?.storedXssSubmitPath,
    storedXssViewPath: input.storedXssViewPath || prev?.storedXssViewPath,
    storedXssFieldName: input.storedXssFieldName || prev?.storedXssFieldName,
    sqlInjectionPostPath: input.sqlInjectionPostPath || prev?.sqlInjectionPostPath,
    sqlInjectionPostField: input.sqlInjectionPostField || prev?.sqlInjectionPostField,
    refundRequestPath: input.refundRequestPath || prev?.refundRequestPath,
    refundTestOrderReference: input.refundTestOrderReference || prev?.refundTestOrderReference,
    refundOrderFieldName: input.refundOrderFieldName || prev?.refundOrderFieldName,
    refundAmountFieldName: input.refundAmountFieldName || prev?.refundAmountFieldName,
    refundOrderTotal: input.refundOrderTotal ?? prev?.refundOrderTotal,
    workflowLaterStepPath: input.workflowLaterStepPath || prev?.workflowLaterStepPath,
    workflowLaterStepMethod: input.workflowLaterStepMethod || prev?.workflowLaterStepMethod,
    workflowStepBodyTemplate: input.workflowStepBodyTemplate || prev?.workflowStepBodyTemplate,
  });
  const updated = await prisma.websiteSecurityConfig.update({
    where: { requestId: found.id },
    data: { apiAuthzConfigEnc, apiAuthzConfigured: true, updatedById: user.id },
  });
  await audit(req, {
    action: 'deepscan.admin_api_credentials_saved',
    entityType: 'WebsiteSecurityConfig',
    entityId: updated.id,
    organizationId: found.organizationId,
    metadata: { requestId: found.id, authType: input.authType, encryptedAtRest: true, secretsLogged: false },
  });
  res.json({ config: serializeMaskedWebsiteConfig(updated) });
});

const discoverLoginSchema = z.object({
  email: z.string().trim().max(254).optional(),
  password: z.string().max(500).optional(),
  loginPageHint: optionalApiPath,
});

deepScanRequestsRouter.post('/admin/:id/discover-login', requireAuth(), requirePlatformAdmin, requireMfa, async (req, res) => {
  const requestId = assertUuid(req.params.id, 'Deep scan request');
  const input = parse(discoverLoginSchema, req.body);
  const found = await prisma.deepScanRequest.findUnique({ where: { id: requestId } });
  if (!found) throw notFound('Deep scan request');
  const cfgRow = await prisma.websiteSecurityConfig.findUnique({ where: { requestId: found.id } });
  const approvedScope = Array.isArray(cfgRow?.approvedScope) ? (cfgRow.approvedScope as string[]) : [found.websiteHost];
  const prev = cfgRow?.apiAuthzConfigured && cfgRow.apiAuthzConfigEnc ? decryptApiAuthzConfig(found.id, cfgRow.apiAuthzConfigEnc) : null;
  const email = input.email || prev?.accountAEmail;
  const password = input.password || prev?.accountAPassword;
  if (!email || !password) {
    throw unprocessable('TEST_ACCOUNT_REQUIRED', 'Provide the test account email and password to discover the login flow with.');
  }

  const discovery = await discoverLoginFlow({
    baseUrl: found.websiteUrl,
    approvedScope,
    email,
    password,
    allowPrivateNetworks: isLabHostAllowed(found.websiteHost),
    loginPageHint: input.loginPageHint || undefined,
  });

  if (discovery.success && prev && prev.authType === 'SESSION_LOGIN') {
    await prisma.websiteSecurityConfig.update({
      where: { requestId: found.id },
      data: { apiAuthzConfigEnc: encryptApiAuthzConfig(found.id, applyLoginDiscovery(prev, discovery)) },
    });
  }

  await audit(req, {
    action: 'deepscan.admin_login_discovery',
    entityType: 'DeepScanRequest',
    entityId: found.id,
    organizationId: found.organizationId,
    metadata: { requestId: found.id, success: discovery.success, loginPath: discovery.loginPath ?? null, triedPages: discovery.triedPages ?? [] },
  });

  res.json({ discovery });
});

deepScanRequestsRouter.post('/admin/:id/verify-credentials', requireAuth(), requirePlatformAdmin, requireMfa, async (req, res) => {
  const requestId = assertUuid(req.params.id, 'Deep scan request');
  const found = await prisma.deepScanRequest.findUnique({ where: { id: requestId } });
  if (!found) throw notFound('Deep scan request');
  const cfgRow = await prisma.websiteSecurityConfig.findUnique({ where: { requestId: found.id } });
  if (!cfgRow?.apiAuthzConfigured || !cfgRow.apiAuthzConfigEnc) {
    throw unprocessable('CREDENTIALS_NOT_CONFIGURED', 'Save API credentials first before testing.');
  }
  let apiCfg = decryptApiAuthzConfig(found.id, cfgRow.apiAuthzConfigEnc);
  const approvedScope = Array.isArray(cfgRow.approvedScope) ? (cfgRow.approvedScope as string[]) : [found.websiteHost];

  // Auto sign-in: for SESSION_LOGIN sites, log in as each configured test
  // account and use the fresh token instead of a manually pasted one.
  let autoLogin: { accountA?: { success: boolean; error?: string }; accountB?: { success: boolean; error?: string } } | undefined;
  const shaped = await ensureLoginShape({ baseUrl: found.websiteUrl, approvedScope, authConfig: apiCfg, allowPrivateNetworks: isLabHostAllowed(found.websiteHost) });
  if (shaped.changed) {
    apiCfg = shaped.config;
    await prisma.websiteSecurityConfig.update({ where: { requestId: found.id }, data: { apiAuthzConfigEnc: encryptApiAuthzConfig(found.id, apiCfg) } });
  } else if (shaped.discovery && !shaped.discovery.success) {
    autoLogin = { accountA: { success: false, error: `Could not learn the login flow automatically: ${shaped.discovery.error ?? 'unknown error'}` } };
  }
  const refreshed = await refreshSessionLoginCredentials({ baseUrl: found.websiteUrl, approvedScope, authConfig: apiCfg });
  if (refreshed.accountA || refreshed.accountB) {
    autoLogin = {
      ...(refreshed.accountA ? { accountA: { success: refreshed.accountA.success, error: refreshed.accountA.error } } : {}),
      ...(refreshed.accountB ? { accountB: { success: refreshed.accountB.success, error: refreshed.accountB.error } } : {}),
    };
  }
  if (refreshed.changed) {
    apiCfg = refreshed.config;
    const reEnc = encryptApiAuthzConfig(found.id, apiCfg);
    await prisma.websiteSecurityConfig.update({ where: { requestId: found.id }, data: { apiAuthzConfigEnc: reEnc } });
  }

  const unauthenticatedPath = apiCfg.unauthenticatedPath || '/api/me';
  const ownerResourcePath = apiCfg.ownerResourcePath || '/api/me';
  const crossTenantResourcePath = apiCfg.crossTenantResourcePath || ownerResourcePath;

  let apiRes: Awaited<ReturnType<typeof runReadOnlyApiAuthorizationChecks>>;
  try {
    apiRes = await runReadOnlyApiAuthorizationChecks({
      baseUrl: found.websiteUrl,
      approvedScope,
      unauthenticatedPath,
      ownerResourcePath,
      crossTenantResourcePath,
      ownerBearerToken: apiCfg.ownerBearerToken,
      otherTenantBearerToken: apiCfg.otherTenantBearerToken,
      authConfig: apiCfg,
    });
  } catch (err) {
    throw unprocessable('CREDENTIAL_VERIFY_FAILED', err instanceof Error ? err.message : 'Credential verification failed');
  }

  const ownerCheck = apiRes.tested.find((t) => t.check === 'owner_access');
  const crossCheck = apiRes.tested.find((t) => t.check === 'cross_tenant_access');
  const hasHtmlFallback = apiRes.findings.some(
    (f) => f.code === 'API_ENDPOINT_RETURNED_HTML' || f.code === 'API_CROSS_TENANT_RETURNED_HTML',
  );
  const hasB = Boolean(
    apiCfg.otherTenantBearerToken ||
      (apiCfg.authType === 'BASIC' && apiCfg.accountBEmail && apiCfg.accountBPassword),
  );

  const accountAExpired = Boolean(apiRes.claimsA?.expired);
  const accountBExpired = Boolean(apiRes.claimsB?.expired);
  const distinctOk = !hasB || Boolean(apiRes.distinctIdentities);

  res.json({
    verification: {
      configured: true,
      authType: apiCfg.authType,
      accountA: {
        configured: true,
        email: apiCfg.accountAEmail ?? null,
        hasPassword: Boolean(apiCfg.accountAPassword),
        tokenMask: maskSecret(apiCfg.ownerBearerToken),
        status: accountAExpired
          ? 'FAILED'
          : ownerCheck && ownerCheck.status >= 200 && ownerCheck.status < 300
            ? (hasHtmlFallback ? 'HTML_FALLBACK' : 'VERIFIED')
            : ownerCheck && (ownerCheck.status === 404 || ownerCheck.status === 405)
              ? 'NOT_VERIFIED'
              : 'FAILED',
        detail: accountAExpired
          ? 'Account A JWT token is expired (exp claim is in the past). Provide a fresh token.'
          : ownerCheck
            ? ownerCheck.status >= 200 && ownerCheck.status < 300
              ? (hasHtmlFallback
                  ? `HTTP ${ownerCheck.status} returned HTML on ${ownerCheck.path} (not JSON API).`
                  : `HTTP ${ownerCheck.status} authenticated JSON response on ${ownerCheck.path}.`)
              : ownerCheck.status === 404 || ownerCheck.status === 405
                ? `Endpoint ${ownerCheck.path} returned HTTP ${ownerCheck.status} (not found/GET unsupported); enter a valid JSON API path.`
                : `Target rejected Account A with HTTP ${ownerCheck.status} on ${ownerCheck.path}.`
            : 'Owner check did not run.',
      },
      accountB: {
        configured: hasB,
        email: apiCfg.accountBEmail ?? null,
        hasPassword: Boolean(apiCfg.accountBPassword),
        tokenMask: maskSecret(apiCfg.otherTenantBearerToken),
        status: !hasB
          ? 'NOT_CONFIGURED'
          : accountBExpired || !distinctOk
            ? 'FAILED'
            : crossCheck && (crossCheck.status === 401 || crossCheck.status === 403 || (crossCheck.status >= 200 && crossCheck.status < 300))
              ? (hasHtmlFallback && crossCheck.status >= 200 && crossCheck.status < 300 ? 'HTML_FALLBACK' : 'VERIFIED')
              : crossCheck && (crossCheck.status === 404 || crossCheck.status === 405)
                ? 'NOT_VERIFIED'
                : 'FAILED',
        detail: !hasB
          ? 'Account B not configured.'
          : accountBExpired
            ? 'Account B JWT token is expired. Provide a fresh token.'
            : !distinctOk
              ? 'Account B token resolves to the same identity (sub) as Account A.'
              : crossCheck
                ? crossCheck.status === 404 || crossCheck.status === 405
                  ? `Endpoint ${crossCheck.path} returned HTTP ${crossCheck.status} (not found/GET unsupported).`
                  : `Cross-tenant check returned HTTP ${crossCheck.status} on ${crossCheck.path}.`
                : 'Cross-tenant check did not run.',
      },
      ...(autoLogin ? { autoLogin } : {}),
    },
  });
});

deepScanRequestsRouter.delete('/admin/:id/api-credentials', requireAuth(), requirePlatformAdmin, requireMfa, async (req, res) => {
  const user = platformUser(req);
  const requestId = assertUuid(req.params.id, 'Deep scan request');
  const found = await prisma.deepScanRequest.findUnique({ where: { id: requestId } });
  if (!found) throw notFound('Deep scan request');
  await ensureWebsiteSecurityConfig(found.id, found.organizationId, [found.websiteHost]);
  const updated = await prisma.websiteSecurityConfig.update({
    where: { requestId: found.id },
    data: { apiAuthzConfigEnc: null, apiAuthzConfigured: false, updatedById: user.id },
  });
  await audit(req, {
    action: 'deepscan.admin_api_credentials_deleted',
    entityType: 'WebsiteSecurityConfig',
    entityId: updated.id,
    organizationId: found.organizationId,
    metadata: { requestId: found.id },
  });
  res.json({ config: serializeMaskedWebsiteConfig(updated) });
});

const adminDbConfigSchema = z.object({
  connectionString: z.string().min(20).max(4096).startsWith('postgres'),
  timeoutMs: z.number().int().min(1000).max(15000).default(5000),
});

deepScanRequestsRouter.put('/admin/:id/database-config', requireAuth(), requirePlatformAdmin, requireMfa, async (req, res) => {
  const user = platformUser(req);
  const requestId = assertUuid(req.params.id, 'Deep scan request');
  const input = parse(adminDbConfigSchema, req.body);
  const found = await prisma.deepScanRequest.findUnique({ where: { id: requestId } });
  if (!found) throw notFound('Deep scan request');
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(input.connectionString);
  } catch {
    throw unprocessable('INVALID_DATABASE_URL', 'Database connection string is not a valid PostgreSQL URL');
  }
  if (parsedUrl.protocol !== 'postgresql:' && parsedUrl.protocol !== 'postgres:') {
    throw unprocessable('INVALID_DATABASE_URL', 'Only PostgreSQL connection strings are accepted');
  }
  const databaseHostPort = parsedUrl.hostname.toLowerCase() + ':' + (parsedUrl.port || '5432');
  if (!config().DB_METADATA_ALLOWED_HOSTS.includes(databaseHostPort)) {
    throw unprocessable('DATABASE_HOST_NOT_ALLOWED', 'Database host and port are not in DB_METADATA_ALLOWED_HOSTS');
  }
  if (!['require', 'verify-ca', 'verify-full'].includes(parsedUrl.searchParams.get('sslmode') ?? '')) {
    throw unprocessable('DATABASE_TLS_REQUIRED', 'Connection string must include sslmode=require or stronger');
  }
  await ensureWebsiteSecurityConfig(found.id, found.organizationId, [found.websiteHost]);
  const dbMetadataConfigEnc = encryptDbMetadataConfig(found.id, {
    connectionString: input.connectionString,
    approvedHostPort: databaseHostPort,
    timeoutMs: input.timeoutMs,
  });
  const updated = await prisma.websiteSecurityConfig.update({
    where: { requestId: found.id },
    data: { dbMetadataConfigEnc, dbMetadataConfigured: true, dbConnectionTimeoutMs: input.timeoutMs, updatedById: user.id },
  });
  await audit(req, {
    action: 'deepscan.admin_db_config_saved',
    entityType: 'WebsiteSecurityConfig',
    entityId: updated.id,
    organizationId: found.organizationId,
    metadata: { requestId: found.id, host: databaseHostPort, encryptedAtRest: true, tlsRequired: true },
  });
  res.json({ config: serializeMaskedWebsiteConfig(updated) });
});

deepScanRequestsRouter.delete('/admin/:id/database-config', requireAuth(), requirePlatformAdmin, requireMfa, async (req, res) => {
  const user = platformUser(req);
  const requestId = assertUuid(req.params.id, 'Deep scan request');
  const found = await prisma.deepScanRequest.findUnique({ where: { id: requestId } });
  if (!found) throw notFound('Deep scan request');
  await ensureWebsiteSecurityConfig(found.id, found.organizationId, [found.websiteHost]);
  const updated = await prisma.websiteSecurityConfig.update({
    where: { requestId: found.id },
    data: { dbMetadataConfigEnc: null, dbMetadataConfigured: false, updatedById: user.id },
  });
  await audit(req, {
    action: 'deepscan.admin_db_config_deleted',
    entityType: 'WebsiteSecurityConfig',
    entityId: updated.id,
    organizationId: found.organizationId,
    metadata: { requestId: found.id },
  });
  res.json({ config: serializeMaskedWebsiteConfig(updated) });
});

deepScanRequestsRouter.post('/admin/:id/start-orchestration', publicScanLimiter, requireAuth(), requirePlatformAdmin, requireMfa, async (req, res) => {
  const requestId = assertUuid(req.params.id, 'Deep scan request');
  const found = await prisma.deepScanRequest.findUnique({ where: { id: requestId } });
  if (!found) throw notFound('Deep scan request');
  if (found.status !== 'APPROVED' || !found.expiresAt || found.expiresAt <= new Date()) {
    throw unprocessable('DEEP_SCAN_ACCESS_INACTIVE', 'Approve the website before starting the orchestrated security workflow');
  }
  // Safety constraint #3: the run mode is derived from the approved modules and
  // is NEVER auto-escalated. A FULL-mode run (destructive / payment-mutating
  // testing) may only be queued with an explicit, one-time, per-host operator
  // confirmation in the request body. SAFE_ACTIVE / PASSIVE runs need nothing
  // extra, so existing callers are unaffected.
  const runMode = effectiveRunMode(found.approvedModules);
  if (runMode === 'FULL') {
    const confirmed = req.body?.fullModeConfirmed === true;
    const confirmedHost = typeof req.body?.confirmedHost === 'string' ? req.body.confirmedHost.trim().toLowerCase() : '';
    if (!confirmed || confirmedHost !== found.websiteHost.toLowerCase()) {
      throw unprocessable(
        'FULL_MODE_CONFIRMATION_REQUIRED',
        `Active destructive/payment testing is enabled for ${found.websiteHost}. Owner-approved? Re-send with { "fullModeConfirmed": true, "confirmedHost": "${found.websiteHost}" } to start this FULL-mode run.`,
      );
    }
  }
  const runId = randomUUID();
  const queued = await prisma.$queryRawUnsafe<Array<{ id: string }>>(
    'INSERT INTO "DeepScanRun" ("id","requestId","organizationId","status") VALUES ($1::uuid,$2::uuid,$3::uuid,\'QUEUED\') ON CONFLICT DO NOTHING RETURNING "id"',
    runId, found.id, found.organizationId,
  );
  if (!queued[0]) throw unprocessable('DEEP_SCAN_ALREADY_RUNNING', 'A scan is already queued or running for this website');
  await audit(req, {
    action: 'deepscan.orchestration_queued',
    entityType: 'DeepScanRun',
    entityId: runId,
    organizationId: found.organizationId,
    metadata: {
      requestId: found.id,
      websiteHost: found.websiteHost,
      runMode,
      ...(runMode === 'FULL' ? { fullModeConfirmed: true, fullTierModules: fullTierModules(found.approvedModules) } : {}),
    },
  });
  res.status(202).json({ run: { id: runId, status: 'QUEUED', runMode } });
});

deepScanRequestsRouter.get('/admin/runs/:runId/report.pdf', requireAuth(), requirePlatformAdmin, async (req, res) => {
  const runId = assertUuid(req.params.runId, 'Assessment run');
  const { run, input } = await loadAssessmentReportInput(runId, null);
  const report = await renderAssessmentPdf(input);
  res.setHeader('content-type', 'application/pdf');
  res.setHeader('content-disposition', `attachment; filename="paymentproof-assessment-${run.id}.pdf"`);
  res.setHeader('content-length', String(report.bytes.length));
  res.setHeader('x-report-sha256', report.sha256);
  res.setHeader('cache-control', 'private, no-store');
  res.status(200).send(report.bytes);
});

deepScanRequestsRouter.get('/admin/runs/:runId/report.json', requireAuth(), requirePlatformAdmin, async (req, res) => {
  const runId = assertUuid(req.params.runId, 'Assessment run');
  const { run, input } = await loadAssessmentReportInput(runId, null);
  const report = buildAssessmentJsonReport(input);
  res.setHeader('content-type', 'application/json');
  res.setHeader('content-disposition', `attachment; filename="paymentproof-assessment-${run.id}.json"`);
  res.setHeader('cache-control', 'private, no-store');
  res.status(200).json(report);
});

deepScanRequestsRouter.get('/admin/runs/:runId/report.sarif', requireAuth(), requirePlatformAdmin, async (req, res) => {
  const runId = assertUuid(req.params.runId, 'Assessment run');
  const { run, input } = await loadAssessmentReportInput(runId, null);
  const report = buildAssessmentSarifReport(input);
  res.setHeader('content-type', 'application/sarif+json');
  res.setHeader('content-disposition', `attachment; filename="paymentproof-assessment-${run.id}.sarif"`);
  res.setHeader('cache-control', 'private, no-store');
  res.status(200).json(report);
});

deepScanRequestsRouter.get('/admin/:id/posture-history', requireAuth(), requirePlatformAdmin, async (req, res) => {
  const requestId = assertUuid(req.params.id, 'Deep scan request');
  const runs = await prisma.$queryRawUnsafe<Array<{ id: string; results: unknown; completedAt: Date | null }>>(
    'SELECT "id","results","completedAt" FROM "DeepScanRun" WHERE "requestId"=$1::uuid AND "status"=\'COMPLETED\' AND "results" IS NOT NULL ORDER BY "completedAt" ASC NULLS LAST LIMIT 100',
    requestId,
  );
  const items = runs.map((run) => {
    const result = run.results && typeof run.results === 'object' ? (run.results as Record<string, unknown>) : {};
    const findings = Array.isArray(result.findings)
      ? result.findings.filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === 'object')
      : [];
    const summary = buildReportSummary(findings.map(enrichFinding), { host: '' });
    return {
      runId: run.id,
      completedAt: run.completedAt?.toISOString() ?? null,
      postureScore: summary.postureScore,
      riskRating: summary.riskRating,
      confirmedCount: summary.counts.confirmed,
      potentialCount: summary.counts.potential,
    };
  });
  res.json({ items });
});

deepScanRequestsRouter.post('/admin/:id/approve', requireAuth(), requirePlatformAdmin, requireMfa, async (req, res) => {
  const user = platformUser(req);
  const requestId = assertUuid(req.params.id, 'Deep scan request');
  const input = parse(approvalSchema, req.body);
  const current = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'SELECT * FROM "DeepScanRequest" WHERE "id"=$1::uuid LIMIT 1', requestId,
  );
  const request = current[0];
  if (!request) throw notFound('Deep scan request');
  if (request.status !== 'PENDING_REVIEW') throw unprocessable('INVALID_STATE', 'Only pending requests can be approved');
  if (!input.documentsReceived || !request.documentEmailSent) throw unprocessable('DOCUMENTS_REQUIRED', 'Confirm receipt and manual review of the company documents');
  const approvedScope = safeScope(input.approvedScope, request.websiteHost);
  if (!approvedScope.includes(request.websiteHost)) throw unprocessable('SCOPE_REQUIRED', 'Approved scope must include the submitted website host');
  const approvedModules = [...new Set(input.approvedModules)];
  if (approvedModules.some((m) => ![...IMPLEMENTED_DEEP_SCAN_MODULES].includes(m))) throw unprocessable('MODULE_NOT_IMPLEMENTED', 'One or more selected modules do not have an execution implementation');
  if (approvedModules.some((m) => !request.requestedModules.includes(m))) throw unprocessable('MODULE_SCOPE_MISMATCH', 'Only requested modules can be approved');
  const now = new Date();
  const expiresAt = new Date(now.getTime() + input.validityDays * 86400_000);
  const updated = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'UPDATE "DeepScanRequest" SET "status"=\'APPROVED\',"documentsReceived"=TRUE,"approvedScope"=$1::jsonb,"approvedModules"=$2::jsonb,"reviewNotes"=$3,"approvedById"=$4::uuid,"approvedAt"=$5,"expiresAt"=$6,"updatedAt"=$5 WHERE "id"=$7::uuid AND "status"=\'PENDING_REVIEW\' RETURNING *',
    JSON.stringify(approvedScope), JSON.stringify(approvedModules), input.reviewNotes, user.id, now, expiresAt, request.id,
  );
  if (!updated[0]) throw unprocessable('INVALID_STATE', 'Request changed during review; reload and try again');
  await audit(req, { action: 'deepscan.approved', entityType: 'DeepScanRequest', entityId: request.id, organizationId: request.organizationId, metadata: { approvedScope, approvedModules, expiresAt } });
  res.json({ request: updated[0] });
});

deepScanRequestsRouter.post('/admin/:id/reject', requireAuth(), requirePlatformAdmin, requireMfa, async (req, res) => {
  const user = platformUser(req);
  const requestId = assertUuid(req.params.id, 'Pending deep scan request');
  const input = parse(z.object({ reviewNotes: z.string().trim().min(5).max(4000) }), req.body);
  const now = new Date();
  const rows = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'UPDATE "DeepScanRequest" SET "status"=\'REJECTED\',"reviewNotes"=$1,"approvedById"=$2::uuid,"rejectedAt"=$3,"updatedAt"=$3 WHERE "id"=$4::uuid AND "status"=\'PENDING_REVIEW\' RETURNING *',
    input.reviewNotes, user.id, now, requestId,
  );
  if (!rows[0]) throw notFound('Pending deep scan request');
  await audit(req, { action: 'deepscan.rejected', entityType: 'DeepScanRequest', entityId: rows[0].id, organizationId: rows[0].organizationId, metadata: { reviewNotes: input.reviewNotes } });
  res.json({ request: rows[0] });
});
