import { prisma, Prisma } from '@paymentproof/database';
import { Router } from 'express';
import { tenant } from '../../lib/context';
import { requireAuth, requireOrg, requirePermission } from '../../middleware/auth';
import { expireStaleAssessments } from '../assessments/routes';
import { expireStaleTargets } from '../targets/routes';

export const dashboardRouter = Router();
dashboardRouter.use(requireAuth(), requireOrg);

/** Every figure here is a live database aggregate for the caller's organization. */
dashboardRouter.get('/overview', requirePermission('assessment.view'), async (req, res) => {
  const { org } = tenant(req);
  const organizationId = org.id;
  await Promise.all([expireStaleTargets(organizationId), expireStaleAssessments(organizationId)]);

  const realTargetWhere: Prisma.TargetWhereInput = { organizationId, NOT: { domain: { startsWith: 'paymentproof-lab-' } } };
  const notFalsePositive: Prisma.FindingWhereInput = { organizationId, status: { not: 'FALSE_POSITIVE' } };
  const [
    legacyTargets,
    legacyVerifiedDomains,
    legacyCompletedAssessments,
    legacyActiveAssessments,
    legacyPendingApprovals,
    legacyConfirmedVulnerabilities,
    legacyCriticalFindings,
    legacyUnresolvedFindings,
    legacyGeneratedReports,
    bySeverity,
    byStatus,
    targetsByStatus,
    deepRequests,
    deepRuns,
    publicScanCounts,
    deepReports,
    confirmedCallbacks,
  ] = await prisma.$transaction([
    prisma.target.count({ where: realTargetWhere }),
    prisma.target.count({ where: { ...realTargetWhere, status: { in: ['VERIFIED', 'APPROVED_PASSIVE', 'APPROVED_DEEP'] } } }),
    prisma.assessment.count({ where: { organizationId, status: 'COMPLETED' } }),
    prisma.assessment.count({ where: { organizationId, status: 'RUNNING' } }),
    prisma.assessment.count({ where: { organizationId, status: 'PENDING_APPROVAL' } }),
    prisma.finding.count({ where: { organizationId, status: 'CONFIRMED' } }),
    prisma.finding.count({ where: { ...notFalsePositive, severity: 'CRITICAL' } }),
    prisma.finding.count({ where: { organizationId, status: { in: ['CONFIRMED', 'SUSPECTED', 'NEEDS_MANUAL_REVIEW'] } } }),
    prisma.report.count({ where: { organizationId, status: 'SUCCEEDED' } }),
    prisma.finding.groupBy({ by: ['severity'], where: notFalsePositive, orderBy: { severity: 'asc' }, _count: { _all: true } }),
    prisma.finding.groupBy({ by: ['status'], where: { organizationId }, orderBy: { status: 'asc' }, _count: { _all: true } }),
    prisma.target.groupBy({ by: ['status'], where: realTargetWhere, orderBy: { status: 'asc' }, _count: { _all: true } }),
    prisma.deepScanRequest.findMany({ where: { organizationId }, select: { status: true, approvedModules: true, expiresAt: true } }),
    prisma.deepScanRun.findMany({ where: { organizationId }, select: { status: true, results: true } }),
    prisma.publicScan.groupBy({ by: ['status'], where: { organizationId }, orderBy: { status: 'asc' }, _count: { _all: true } }),
    prisma.deepScanReport.count({ where: { organizationId } }),
    prisma.ssrfCallbackToken.count({ where: { organizationId, hitCount: { gt: 0 } } }),
  ]);

  const now = new Date();
  const count = (g: { _count: unknown }) => (g._count as { _all: number })._all;
  const targetStatusMap = new Map<string, number>(targetsByStatus.map((g) => [g.status, count(g)]));
  let approvedRequestCount = 0;
  let pendingRequestCount = 0;
  for (const reqItem of deepRequests) {
    if (reqItem.status === 'PENDING_REVIEW') {
      pendingRequestCount += 1;
      targetStatusMap.set('PENDING_VERIFICATION', (targetStatusMap.get('PENDING_VERIFICATION') ?? 0) + 1);
    } else if (reqItem.status === 'APPROVED') {
      if (reqItem.expiresAt && reqItem.expiresAt <= now) {
        targetStatusMap.set('EXPIRED', (targetStatusMap.get('EXPIRED') ?? 0) + 1);
      } else {
        approvedRequestCount += 1;
        const mods = Array.isArray(reqItem.approvedModules) ? (reqItem.approvedModules as string[]) : [];
        const hasDeep = mods.some((m) => m !== 'PASSIVE_WEBSITE_SCAN');
        const bucket = hasDeep ? 'APPROVED_DEEP' : 'APPROVED_PASSIVE';
        targetStatusMap.set(bucket, (targetStatusMap.get(bucket) ?? 0) + 1);
      }
    } else if (reqItem.status === 'REJECTED') {
      targetStatusMap.set('SUSPENDED', (targetStatusMap.get('SUSPENDED') ?? 0) + 1);
    }
  }

  const severityMap = new Map<string, number>(bySeverity.map((g) => [g.severity, count(g)]));
  const statusMap = new Map<string, number>(byStatus.map((g) => [g.status, count(g)]));
  let extraConfirmed = 0;
  let extraCritical = 0;
  let extraUnresolved = 0;
  let activeDeepRuns = 0;
  let completedDeepRuns = 0;

  for (const run of deepRuns) {
    if (run.status === 'QUEUED' || run.status === 'RUNNING') activeDeepRuns += 1;
    if (run.status !== 'COMPLETED') continue;
    completedDeepRuns += 1;
    const rawFindings = run.results && typeof run.results === 'object' && Array.isArray((run.results as { findings?: unknown[] }).findings)
      ? (run.results as { findings: Array<Record<string, unknown>> }).findings
      : [];
    for (const f of rawFindings) {
      const sev = typeof f?.severity === 'string' ? f.severity.toUpperCase() : 'INFORMATIONAL';
      const conf = typeof f?.confidence === 'string' ? f.confidence.toUpperCase() : 'LOW';
      if (!['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'].includes(sev)) continue;
      severityMap.set(sev, (severityMap.get(sev) ?? 0) + 1);
      if (sev === 'CRITICAL') extraCritical += 1;
      extraUnresolved += 1;
      if (conf === 'HIGH') {
        extraConfirmed += 1;
        statusMap.set('CONFIRMED', (statusMap.get('CONFIRMED') ?? 0) + 1);
      } else {
        statusMap.set('SUSPECTED', (statusMap.get('SUSPECTED') ?? 0) + 1);
      }
    }
  }
  if (confirmedCallbacks > 0) {
    severityMap.set('HIGH', (severityMap.get('HIGH') ?? 0) + confirmedCallbacks);
    statusMap.set('CONFIRMED', (statusMap.get('CONFIRMED') ?? 0) + confirmedCallbacks);
    extraConfirmed += confirmedCallbacks;
    extraUnresolved += confirmedCallbacks;
  }

  const publicRunning = publicScanCounts.find((g) => g.status === 'RUNNING');
  const publicCompleted = publicScanCounts.find((g) => g.status === 'COMPLETED');

  // Weekly activity for the last 12 weeks (UTC weeks), zero-filled.
  const weeks = await prisma.$queryRaw<Array<{ week: Date; created: bigint; completed: bigint }>>(Prisma.sql`
    WITH w AS (
      SELECT generate_series(date_trunc('week', now() AT TIME ZONE 'UTC') - interval '11 weeks',
                             date_trunc('week', now() AT TIME ZONE 'UTC'), interval '1 week') AS week
    )
    SELECT w.week,
      (
        (SELECT count(*) FROM "Assessment" a WHERE a."organizationId" = ${organizationId}::uuid
           AND date_trunc('week', a."createdAt" AT TIME ZONE 'UTC') = w.week) +
        (SELECT count(*) FROM "DeepScanRun" r WHERE r."organizationId" = ${organizationId}::uuid
           AND date_trunc('week', r."startedAt" AT TIME ZONE 'UTC') = w.week) +
        (SELECT count(*) FROM "PublicScan" p WHERE p."organizationId" = ${organizationId}::uuid
           AND date_trunc('week', p."startedAt" AT TIME ZONE 'UTC') = w.week)
      ) AS created,
      (
        (SELECT count(*) FROM "Assessment" a WHERE a."organizationId" = ${organizationId}::uuid
           AND a."status" = 'COMPLETED' AND date_trunc('week', a."completedAt" AT TIME ZONE 'UTC') = w.week) +
        (SELECT count(*) FROM "DeepScanRun" r WHERE r."organizationId" = ${organizationId}::uuid
           AND r."status" = 'COMPLETED' AND date_trunc('week', r."completedAt" AT TIME ZONE 'UTC') = w.week) +
        (SELECT count(*) FROM "PublicScan" p WHERE p."organizationId" = ${organizationId}::uuid
           AND p."status" = 'COMPLETED' AND date_trunc('week', p."completedAt" AT TIME ZONE 'UTC') = w.week)
      ) AS completed
    FROM w ORDER BY w.week`);

  const recentActivity = org.permissions.has('audit.view')
    ? await prisma.auditLog.findMany({
        where: { organizationId },
        orderBy: { createdAt: 'desc' },
        take: 8,
        select: { id: true, action: true, entityType: true, entityId: true, createdAt: true, actor: { select: { name: true } } },
      })
    : [];

  res.json({
    cards: {
      totalTargets: legacyTargets + deepRequests.length,
      verifiedDomains: legacyVerifiedDomains + approvedRequestCount,
      completedAssessments: legacyCompletedAssessments + completedDeepRuns + (publicCompleted ? count(publicCompleted) : 0),
      activeAssessments: legacyActiveAssessments + activeDeepRuns + (publicRunning ? count(publicRunning) : 0),
      pendingApprovals: legacyPendingApprovals + pendingRequestCount,
      confirmedVulnerabilities: legacyConfirmedVulnerabilities + extraConfirmed,
      criticalFindings: legacyCriticalFindings + extraCritical,
      unresolvedFindings: legacyUnresolvedFindings + extraUnresolved,
      generatedReports: legacyGeneratedReports + deepReports,
    },
    findingsBySeverity: [...severityMap.entries()].map(([severity, c]) => ({ severity, count: c })),
    findingsByStatus: [...statusMap.entries()].map(([status, c]) => ({ status, count: c })),
    targetsByStatus: [...targetStatusMap.entries()].map(([status, c]) => ({ status, count: c })),
    assessmentActivity: weeks.map((w) => ({ week: w.week.toISOString().slice(0, 10), created: Number(w.created), completed: Number(w.completed) })),
    recentActivity,
  });
});
