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
publicScanRouter.post('/', publicScanLimiter, requirePermission('publicscan.create'), async (req, res) => {
  const { user, org } = tenant(req);
  const input = parse(createPublicScanSchema, req.body);

  const url = new URL(input.url);
  let host: string;
  try {
    host = normalizeHost(url.hostname);
  } catch {
    throw unprocessable('INVALID_HOST', 'The website host name is not valid');
  }
  // Local-lab exception is for development fixtures only. Public company
  // websites need no target registration or website-owner verification.
  if (!isLabHostAllowed(host)) {
    if (ipaddr.isValid(host)) throw unprocessable('IP_TARGET_NOT_ALLOWED', 'Enter a domain name, not an IP address');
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
  await audit(req, { action: 'publicscan.started', entityType: 'PublicScan', entityId: scan.id, metadata: { url: url.toString(), host } });

  // Fire-and-forget: a full crawl can take well over a minute, so the request
  // returns immediately with the RUNNING row and the dashboard polls GET /:id
  // for completion (same pattern as assessments/engine.ts's deep-scan runner).
  // Holding the HTTP connection open for the whole crawl is what previously
  // caused the client-side request to be aborted/timed out mid-scan.
  runScanInBackground(req, scan.id, url.toString(), input.maxPages, input.maxDepth).catch((err) =>
    logger.error({ err, scanId: scan.id }, 'public scan execution failed'),
  );

  res.status(202).json({ scan: serialize(scan) });
});

async function runScanInBackground(req: Parameters<typeof audit>[0], scanId: string, targetUrl: string, maxPages: number | undefined, maxDepth: number | undefined) {
  try {
    const report = await runPublicScan(targetUrl, { maxPages, maxDepth });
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
