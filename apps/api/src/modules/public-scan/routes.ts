import { prisma, type Prisma } from '@paymentproof/database';
import { normalizeHost } from '@paymentproof/security-utils';
import { createPublicScanSchema, paginationSchema } from '@paymentproof/validation';
import { Router } from 'express';
import ipaddr from 'ipaddr.js';
import { audit } from '../../lib/audit';
import { tenant } from '../../lib/context';
import { notFound, unprocessable } from '../../lib/errors';
import { logger } from '../../lib/logger';
import { isLabHostAllowed } from '../../lib/network';
import { pageArgs, parse } from '../../lib/validate';
import { requireAuth, requireOrg, requirePermission } from '../../middleware/auth';
import { publicScanLimiter } from '../../middleware/rate-limit';
import { PublicScanError, runPublicScan } from './engine';

export const publicScanRouter = Router();
publicScanRouter.use(requireAuth(), requireOrg);

/** At most this many public scans may be in flight per organization at once. */
const MAX_CONCURRENT_PER_ORG = 3;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function serialize(s: Prisma.PublicScanGetPayload<object>) {
  return {
    id: s.id,
    url: s.url,
    host: s.host,
    status: s.status,
    overallRiskScore: s.overallRiskScore,
    modules: s.status === 'RUNNING' ? undefined : s.modules,
    error: s.error,
    startedAt: s.startedAt,
    completedAt: s.completedAt,
  };
}

publicScanRouter.get('/approved-sites', requirePermission('publicscan.view'), async (req, res) => {
  const { org } = tenant(req);
  const requests = await prisma.deepScanRequest.findMany({
    where: { organizationId: org.id, status: 'APPROVED', expiresAt: { gt: new Date() } },
    orderBy: { approvedAt: 'desc' },
    take: 100,
  });
  const items = requests
    .filter((item) => Array.isArray(item.approvedModules) && (item.approvedModules as string[]).includes('PASSIVE_WEBSITE_SCAN'))
    .map((item) => ({ requestId: item.id, companyName: item.companyName, websiteUrl: item.websiteUrl, websiteHost: item.websiteHost, expiresAt: item.expiresAt }));
  res.json({ items });
});

publicScanRouter.get('/', requirePermission('publicscan.view'), async (req, res) => {
  const { org } = tenant(req);
  const q = parse(paginationSchema, req.query);
  const where: Prisma.PublicScanWhereInput = { organizationId: org.id, ...(q.q ? { OR: [{ url: { contains: q.q, mode: 'insensitive' } }, { host: { contains: q.q, mode: 'insensitive' } }] } : {}) };
  const [items, total] = await prisma.$transaction([
    prisma.publicScan.findMany({ where, orderBy: { startedAt: 'desc' }, ...pageArgs(q.page, q.pageSize) }),
    prisma.publicScan.count({ where }),
  ]);
  res.json({ items: items.map(serialize), page: q.page, pageSize: q.pageSize, total });
});

publicScanRouter.get('/:id', requirePermission('publicscan.view'), async (req, res) => {
  if (!UUID_RE.test(req.params.id)) throw notFound('Scan');
  const { org } = tenant(req);
  const scan = await prisma.publicScan.findFirst({ where: { id: req.params.id, organizationId: org.id } });
  if (!scan) throw notFound('Scan');
  res.json({ scan: serialize(scan) });
});

/**
 * Part A / Part C: run a passive scan against a public live website URL.
 * Website-owner verification and target/assessment approval are deliberately
 * not required. SaaS authentication, organization isolation, application
 * permissions, rate limits, and SSRF protections still apply. The scanner is
 * read-only; see engine.ts for the exact observation boundary.
 */
/**
 * Run a passive assessment only for a website that a platform administrator
 * has added and approved after reviewing the emailed authorization document.
 * The caller supplies a request ID, never an arbitrary URL.
 */
publicScanRouter.post('/', publicScanLimiter, requirePermission('publicscan.create'), async (req, res) => {
  const { user, org } = tenant(req);
  const input = parse(createPublicScanSchema, req.body);
  const authorization = await prisma.deepScanRequest.findFirst({
    where: { id: input.requestId, organizationId: org.id, status: 'APPROVED', expiresAt: { gt: new Date() } },
  });
  if (!authorization || !Array.isArray(authorization.approvedModules) || !(authorization.approvedModules as string[]).includes('PASSIVE_WEBSITE_SCAN')) {
    throw unprocessable('PASSIVE_SCAN_NOT_APPROVED', 'This website does not have an active administrator-approved passive scan authorization');
  }

  const url = new URL(authorization.websiteUrl);
  let host: string;
  try {
    host = normalizeHost(url.hostname);
  } catch {
    throw unprocessable('INVALID_HOST', 'The approved website host name is not valid');
  }
  if (host !== authorization.websiteHost) {
    throw unprocessable('APPROVED_HOST_MISMATCH', 'The approved website host no longer matches the stored website URL');
  }
  const approvedScope = Array.isArray(authorization.approvedScope) ? authorization.approvedScope as string[] : [];
  const inScope = approvedScope.some((pattern) => pattern === host || (pattern.startsWith('*.') && host.endsWith(pattern.slice(1))));
  if (!inScope) throw unprocessable('PASSIVE_SCAN_SCOPE_MISMATCH', 'The website host is outside the administrator-approved scope');

  if (!isLabHostAllowed(host)) {
    if (ipaddr.isValid(host)) throw unprocessable('IP_TARGET_NOT_ALLOWED', 'Approved public scans require a domain name');
    if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || !host.includes('.')) {
      throw unprocessable('NON_PUBLIC_DOMAIN', 'The public scanner only accepts public domain names');
    }
  }

  const inFlight = await prisma.publicScan.count({ where: { organizationId: org.id, status: 'RUNNING' } });
  if (inFlight >= MAX_CONCURRENT_PER_ORG) {
    throw unprocessable('TOO_MANY_CONCURRENT_SCANS', `Only ${MAX_CONCURRENT_PER_ORG} public scans may run at once for this organization. Wait for one to finish.`);
  }

  const scan = await prisma.publicScan.create({
    data: { organizationId: org.id, createdById: user.id, url: url.toString(), host, status: 'RUNNING', modules: [] },
  });
  await audit(req, { action: 'publicscan.started', entityType: 'PublicScan', entityId: scan.id, metadata: { url: url.toString(), host, authorizationRequestId: authorization.id } });

  runScanInBackground(req, scan.id, url.toString(), approvedScope, input.maxPages, input.maxDepth).catch((err) =>
    logger.error({ err, scanId: scan.id }, 'public scan execution failed'),
  );

  res.status(202).json({ scan: serialize(scan) });
});

async function runScanInBackground(
  req: Parameters<typeof audit>[0],
  scanId: string,
  targetUrl: string,
  approvedScope: string[],
  maxPages: number | undefined,
  maxDepth: number | undefined,
) {
  try {
    const report = await runPublicScan(targetUrl, { maxPages, maxDepth, allowedHostPatterns: approvedScope });
    const updated = await prisma.publicScan.update({
      where: { id: scanId },
      data: { status: 'COMPLETED', host: report.host, modules: report.modules as unknown as Prisma.InputJsonValue, overallRiskScore: report.overallRiskScore, completedAt: new Date() },
    });
    await audit(req, { action: 'publicscan.completed', entityType: 'PublicScan', entityId: updated.id, metadata: { overallRiskScore: report.overallRiskScore, findingCount: report.modules.flatMap((m) => m.findings).length } });
  } catch (e) {
    const message = e instanceof PublicScanError ? e.message : 'The scan could not be completed';
    await prisma.publicScan.update({ where: { id: scanId }, data: { status: 'FAILED', error: message, completedAt: new Date() } });
    await audit(req, { action: 'publicscan.failed', entityType: 'PublicScan', entityId: scanId, metadata: { reason: message } });
  }
}
