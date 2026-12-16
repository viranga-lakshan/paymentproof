import { prisma } from '@paymentproof/database';
import { httpUrlSchema, z } from '@paymentproof/validation';
import { Router, type NextFunction, type Request, type Response } from 'express';
import { randomUUID } from 'node:crypto';
import ipaddr from 'ipaddr.js';
import { normalizeHost, normalizeHostPattern, SecretBox } from '@paymentproof/security-utils';
import { config } from '../../config/env';
import { audit } from '../../lib/audit';
import { tenant } from '../../lib/context';
import { forbidden, notFound, unprocessable } from '../../lib/errors';
import { parse } from '../../lib/validate';
import { requireAuth, requireMfa, requireOrg, requirePermission } from '../../middleware/auth';
import { publicScanLimiter } from '../../middleware/rate-limit';
import { renderAssessmentPdf } from './pdf-report';
import { runReadOnlyApiAuthorizationChecks } from './api-authz-live';
import { runDatabaseMetadataReview } from './database-metadata';

export const deepScanRequestsRouter = Router();
const modules = ['PASSIVE_WEBSITE_SCAN', 'SQL_INJECTION_SAFE', 'API_SECURITY', 'AUTHENTICATION', 'CONFIGURATION', 'TLS_HEADERS', 'WEBSITE_CRAWL', 'XSS_REFLECTION_SAFE', 'SSRF_CALLBACK_SAFE', 'DATABASE_METADATA'] as const;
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
  res.json({ items: rows });
});



const adminCreateSchema = z.object({
  organizationId: z.uuid(),
  companyName: z.string().trim().min(2).max(200),
  contactName: z.string().trim().min(2).max(150),
  contactEmail: z.email().trim().toLowerCase().max(254),
  websiteUrl: httpUrlSchema,
  documentReference: z.string().trim().max(500).optional(),
  includeSqlInjection: z.boolean().default(false),
  includeReflectedXss: z.boolean().default(false),
  includeSsrfCallback: z.boolean().default(false),
  includeApiSecurity: z.boolean().default(false),
  includeDatabaseMetadata: z.boolean().default(false),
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
  const organization = await prisma.organization.findUnique({ where: { id: input.organizationId }, select: { id: true } });
  if (!organization) throw notFound('Organization');
  const websiteHost = hostOf(input.websiteUrl);
  const id = randomUUID();
  const requestedModules = ['PASSIVE_WEBSITE_SCAN', ...(input.includeSqlInjection ? ['SQL_INJECTION_SAFE'] : []), ...(input.includeReflectedXss ? ['XSS_REFLECTION_SAFE'] : []), ...(input.includeSsrfCallback ? ['SSRF_CALLBACK_SAFE'] : []), ...(input.includeApiSecurity ? ['API_SECURITY'] : []), ...(input.includeDatabaseMetadata ? ['DATABASE_METADATA'] : [])];
  const rows = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'INSERT INTO "DeepScanRequest" ("id","organizationId","requestedById","companyName","contactName","contactEmail","websiteUrl","websiteHost","requestedScope","requestedModules","documentEmailSent","documentReference") VALUES ($1::uuid,$2::uuid,$3::uuid,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,TRUE,$11) RETURNING *',
    id, input.organizationId, user.id, input.companyName, input.contactName, input.contactEmail,
    input.websiteUrl, websiteHost, JSON.stringify([websiteHost]), JSON.stringify(requestedModules), input.documentReference ?? null,
  );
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
    if (callbackHits > 0 && !findings.some((finding) => finding && typeof finding === 'object' && 'code' in finding && (finding as {code: unknown}).code === 'SSRF_CALLBACK_CONFIRMED')) {
      findings.push({
        code: 'SSRF_CALLBACK_CONFIRMED',
        title: 'Server-side request reached the controlled callback receiver',
        severity: 'HIGH',
        confidence: 'HIGH',
        description: 'The operator-controlled external callback endpoint received a request associated with this assessment token. This confirms an outbound request from the target environment, but does not prove access to an internal service or private data.',
        recommendation: 'Trace the affected URL-fetch feature, enforce destination allowlists, reject private/loopback/link-local/metadata addresses after DNS resolution, and validate every redirect hop.',
        evidence: { callbackHits, firstSeenAt: ssrfCallbacks.find((callback) => callback.firstSeenAt)?.firstSeenAt?.toISOString() ?? null, lastSeenAt: ssrfCallbacks.find((callback) => callback.lastSeenAt)?.lastSeenAt?.toISOString() ?? null },
      });
    }
    return { ...run, results: { ...result, findings }, ssrfCallbacks };
  }));
  res.json({ items });
});

deepScanRequestsRouter.post('/runs/:runId/reports', requireAuth(), requireOrg, requirePermission('publicscan.view'), async (req, res) => {
  const { org } = tenant(req);
  const userId = req.ctx.user!.id;
  const rows = await prisma.$queryRawUnsafe<Array<{
    id: string; requestId: string; status: string; results: unknown; completedAt: Date | null;
    websiteHost: string; companyName: string;
  }>>(
    'SELECT r."id",r."requestId",r."status",r."results",r."completedAt",d."websiteHost",d."companyName" FROM "DeepScanRun" r JOIN "DeepScanRequest" d ON d."id"=r."requestId" WHERE r."id"=$1::uuid AND r."organizationId"=$2::uuid AND d."organizationId"=$2::uuid LIMIT 1',
    req.params.runId, org.id,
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
  if (callbackHits > 0) findings.push({
    code: 'SSRF_CALLBACK_CONFIRMED',
    title: 'Server-side request reached the controlled callback receiver',
    severity: 'HIGH',
    confidence: 'HIGH',
    description: 'The operator-controlled external callback endpoint received a request associated with this assessment token. This confirms an outbound request from the target environment, but does not prove access to an internal service or private data.',
    recommendation: 'Trace the affected URL-fetch feature, enforce destination allowlists, reject private/loopback/link-local/metadata addresses after DNS resolution, and validate every redirect hop.',
    evidence: { callbackHits },
  });
  const report = renderAssessmentPdf({
    title: `Security Assessment - ${run.companyName}`,
    generatedAt: run.completedAt ?? new Date(),
    requestId: run.requestId,
    runId: run.id,
    host: run.websiteHost,
    status: run.status,
    summary: String(result.summary ?? 'Assessment completed; see finding list.'),
    scopeNote: String(result.scopeNote ?? 'Only approved modules and scope were assessed.') + findingDeltaNote(result.findingDelta),
    findings,
  });
  const snapshot = {
    requestId: run.requestId, runId: run.id, host: run.websiteHost, companyName: run.companyName,
    completedAt: run.completedAt?.toISOString() ?? null, summary: String(result.summary ?? ''),
    scopeNote: String(result.scopeNote ?? '') + findingDeltaNote(result.findingDelta), findings, callbackObservations: callbackRecords, findingDelta: result.findingDelta ?? null, reportSha256: report.sha256,
  };
  const saved = await prisma.deepScanReport.create({
    data: { id: randomUUID(), organizationId: org.id, runId: run.id, generatedById: userId, sha256: report.sha256, contentBytes: report.bytes, snapshot: JSON.parse(JSON.stringify(snapshot)) },
    select: { id: true, sha256: true, createdAt: true },
  });
  await audit(req, { action: 'deepscan.report.generated', entityType: 'DeepScanReport', entityId: saved.id, organizationId: org.id, metadata: { runId: run.id, sha256: saved.sha256, immutableSnapshot: true } });
  res.status(201).json({ report: saved });
});

deepScanRequestsRouter.get('/reports/:reportId.pdf', requireAuth(), requireOrg, requirePermission('publicscan.view'), async (req, res) => {
  const { org } = tenant(req);
  const report = await prisma.deepScanReport.findFirst({
    where: { id: req.params.reportId, organizationId: org.id },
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
  const rows = await prisma.$queryRawUnsafe<Array<{
    id: string; requestId: string; status: string; results: unknown; completedAt: Date | null;
    websiteHost: string; companyName: string;
  }>>(
    'SELECT r."id",r."requestId",r."status",r."results",r."completedAt",d."websiteHost",d."companyName" FROM "DeepScanRun" r JOIN "DeepScanRequest" d ON d."id"=r."requestId" WHERE r."id"=$1::uuid AND r."organizationId"=$2::uuid AND d."organizationId"=$2::uuid LIMIT 1',
    req.params.runId, org.id,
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
  const report = renderAssessmentPdf({
    title: `Security Assessment - ${run.companyName}`,
    generatedAt: run.completedAt ?? new Date(),
    requestId: run.requestId,
    runId: run.id,
    host: run.websiteHost,
    status: run.status,
    summary: String(result.summary ?? 'Assessment completed; see finding list.'),
    scopeNote: String(result.scopeNote ?? 'Only approved modules and scope were assessed.'),
    findings,
  });
  res.setHeader('content-type', 'application/pdf');
  res.setHeader('content-disposition', `attachment; filename="paymentproof-assessment-${run.id}.pdf"`);
  res.setHeader('content-length', String(report.bytes.length));
  res.setHeader('x-report-sha256', report.sha256);
  res.setHeader('cache-control', 'private, no-store');
  res.status(200).send(report.bytes);
});

deepScanRequestsRouter.get('/runs/:runId/callbacks', requireAuth(), requireOrg, requirePermission('publicscan.view'), async (req, res) => {
  const { org } = tenant(req);
  const rows = await prisma.$queryRawUnsafe<Array<{ results: unknown }>>(
    'SELECT "results" FROM "DeepScanRun" WHERE "id"=$1::uuid AND "organizationId"=$2::uuid LIMIT 1',
    req.params.runId, org.id,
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
  const owned = await prisma.$queryRawUnsafe<Array<{ id: string }>>(
    'SELECT "id" FROM "DeepScanRequest" WHERE "id"=$1::uuid AND "organizationId"=$2::uuid LIMIT 1', req.params.id, org.id,
  );
  if (!owned[0]) throw notFound('Deep scan request');
  const runs = await prisma.$queryRawUnsafe<Array<Record<string, unknown>>>(
    'SELECT "id","status","results","error","startedAt","completedAt","retestOfRunId" FROM "DeepScanRun" WHERE "requestId"=$1::uuid AND "organizationId"=$2::uuid ORDER BY "startedAt" DESC LIMIT 50',
    req.params.id, org.id,
  );
  res.json({ items: runs });
});

deepScanRequestsRouter.post('/runs/:runId/retest', publicScanLimiter, requireAuth(), requireOrg, requirePermission('publicscan.create'), async (req, res) => {
  const { org } = tenant(req);
  const previousRuns = await prisma.$queryRawUnsafe<Array<{ id: string; requestId: string; status: string; results: unknown }>>(
    'SELECT "id","requestId","status","results" FROM "DeepScanRun" WHERE "id"=$1::uuid AND "organizationId"=$2::uuid LIMIT 1',
    req.params.runId, org.id,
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
  const input = parse(databaseMetadataConfigSchema, req.body);
  const requests = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'SELECT * FROM "DeepScanRequest" WHERE "id"=$1::uuid AND "organizationId"=$2::uuid LIMIT 1',
    req.params.id, org.id,
  );
  const request = requests[0];
  if (!request) throw notFound('Deep scan request');
  if (request.status !== 'APPROVED' || !request.expiresAt || new Date(request.expiresAt) <= new Date() || !request.approvedModules?.includes('DATABASE_METADATA')) {
    throw unprocessable('DATABASE_METADATA_NOT_APPROVED', 'Database metadata review requires current explicit administrator approval');
  }
  const parsedUrl = new URL(input.connectionString);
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
  const { retestOfRunId } = parse(z.object({ retestOfRunId: z.uuid().optional() }), req.body ?? {});
  const requests = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'SELECT * FROM "DeepScanRequest" WHERE "id"=$1::uuid AND "organizationId"=$2::uuid LIMIT 1',
    req.params.id, org.id,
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
  const results = await runDatabaseMetadataReview(stored.connectionString);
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
  const input = parse(apiAuthzTestSchema, req.body);
  const rows = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'SELECT * FROM "DeepScanRequest" WHERE "id"=$1::uuid AND "organizationId"=$2::uuid LIMIT 1',
    req.params.id, org.id,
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
  const rawResults = await runReadOnlyApiAuthorizationChecks({
    baseUrl: request.websiteUrl,
    approvedScope: request.approvedScope ?? [request.websiteHost],
    ...credentials,
  });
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
  const requests = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'SELECT * FROM "DeepScanRequest" WHERE "id"=$1::uuid AND "organizationId"=$2::uuid LIMIT 1', req.params.id, org.id,
  );
  const request = requests[0];
  if (!request) throw notFound('Deep scan request');
  if (request.status !== 'APPROVED' || !request.expiresAt || new Date(request.expiresAt) <= new Date()) {
    throw unprocessable('DEEP_SCAN_ACCESS_INACTIVE', 'This request is not approved or its access window has expired');
  }
  if (!request.approvedModules?.some((module) => ['SQL_INJECTION_SAFE', 'XSS_REFLECTION_SAFE', 'SSRF_CALLBACK_SAFE'].includes(module))) {
    throw unprocessable('MODULE_NOT_APPROVED', 'No supported active verification module was included in the approved modules');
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

deepScanRequestsRouter.get('/admin', requireAuth(), requirePlatformAdmin, async (_req, res) => {
  const rows = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'SELECT d.*,o."name" AS "organizationName" FROM "DeepScanRequest" d JOIN "Organization" o ON o."id"=d."organizationId" ORDER BY CASE WHEN d."status"=\'PENDING_REVIEW\' THEN 0 ELSE 1 END,d."createdAt" DESC LIMIT 200',
  );
  res.json({ items: rows });
});

deepScanRequestsRouter.post('/admin/:id/approve', requireAuth(), requirePlatformAdmin, requireMfa, async (req, res) => {
  const user = platformUser(req);
  const input = parse(approvalSchema, req.body);
  const current = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'SELECT * FROM "DeepScanRequest" WHERE "id"=$1::uuid LIMIT 1', req.params.id,
  );
  const request = current[0];
  if (!request) throw notFound('Deep scan request');
  if (request.status !== 'PENDING_REVIEW') throw unprocessable('INVALID_STATE', 'Only pending requests can be approved');
  if (!input.documentsReceived || !request.documentEmailSent) throw unprocessable('DOCUMENTS_REQUIRED', 'Confirm receipt and manual review of the company documents');
  const approvedScope = safeScope(input.approvedScope, request.websiteHost);
  if (!approvedScope.includes(request.websiteHost)) throw unprocessable('SCOPE_REQUIRED', 'Approved scope must include the submitted website host');
  const approvedModules = [...new Set(input.approvedModules)];
  if (approvedModules.some((m) => !['PASSIVE_WEBSITE_SCAN', 'SQL_INJECTION_SAFE', 'XSS_REFLECTION_SAFE', 'SSRF_CALLBACK_SAFE', 'API_SECURITY', 'DATABASE_METADATA'].includes(m))) throw unprocessable('MODULE_NOT_IMPLEMENTED', 'One or more selected modules do not have an execution implementation');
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
  const input = z.object({ reviewNotes: z.string().trim().min(5).max(4000) }).parse(req.body);
  const now = new Date();
  const rows = await prisma.$queryRawUnsafe<DeepScanRequestRow[]>(
    'UPDATE "DeepScanRequest" SET "status"=\'REJECTED\',"reviewNotes"=$1,"approvedById"=$2::uuid,"rejectedAt"=$3,"updatedAt"=$3 WHERE "id"=$4::uuid AND "status"=\'PENDING_REVIEW\' RETURNING *',
    input.reviewNotes, user.id, now, req.params.id,
  );
  if (!rows[0]) throw notFound('Pending deep scan request');
  await audit(req, { action: 'deepscan.rejected', entityType: 'DeepScanRequest', entityId: rows[0].id, organizationId: rows[0].organizationId, metadata: { reviewNotes: input.reviewNotes } });
  res.json({ request: rows[0] });
});
