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

  const notFalsePositive: Prisma.FindingWhereInput = { organizationId, status: { not: 'FALSE_POSITIVE' } };
  const [
    totalTargets,
    verifiedDomains,
    completedAssessments,
    activeAssessments,
    pendingApprovals,
    confirmedVulnerabilities,
    criticalFindings,
    unresolvedFindings,
    generatedReports,
    bySeverity,
    byStatus,
    targetsByStatus,
  ] = await prisma.$transaction([
    prisma.target.count({ where: { organizationId } }),
    prisma.target.count({ where: { organizationId, status: { in: ['VERIFIED', 'APPROVED_PASSIVE', 'APPROVED_DEEP'] } } }),
    prisma.assessment.count({ where: { organizationId, status: 'COMPLETED' } }),
    prisma.assessment.count({ where: { organizationId, status: 'RUNNING' } }),
    prisma.assessment.count({ where: { organizationId, status: 'PENDING_APPROVAL' } }),
    prisma.finding.count({ where: { organizationId, status: 'CONFIRMED' } }),
    prisma.finding.count({ where: { ...notFalsePositive, severity: 'CRITICAL' } }),
    prisma.finding.count({ where: { organizationId, status: { in: ['CONFIRMED', 'SUSPECTED', 'NEEDS_MANUAL_REVIEW'] } } }),
    prisma.report.count({ where: { organizationId, status: 'SUCCEEDED' } }),
    prisma.finding.groupBy({ by: ['severity'], where: notFalsePositive, orderBy: { severity: 'asc' }, _count: { _all: true } }),
    prisma.finding.groupBy({ by: ['status'], where: { organizationId }, orderBy: { status: 'asc' }, _count: { _all: true } }),
    prisma.target.groupBy({ by: ['status'], where: { organizationId }, orderBy: { status: 'asc' }, _count: { _all: true } }),
  ]);

  // Weekly activity for the last 12 weeks (UTC weeks), zero-filled.
  const weeks = await prisma.$queryRaw<Array<{ week: Date; created: bigint; completed: bigint }>>(Prisma.sql`
    WITH w AS (
      SELECT generate_series(date_trunc('week', now() AT TIME ZONE 'UTC') - interval '11 weeks',
                             date_trunc('week', now() AT TIME ZONE 'UTC'), interval '1 week') AS week
    )
    SELECT w.week,
      (SELECT count(*) FROM "Assessment" a WHERE a."organizationId" = ${organizationId}::uuid
         AND date_trunc('week', a."createdAt" AT TIME ZONE 'UTC') = w.week) AS created,
      (SELECT count(*) FROM "Assessment" a WHERE a."organizationId" = ${organizationId}::uuid
         AND a."status" = 'COMPLETED' AND date_trunc('week', a."completedAt" AT TIME ZONE 'UTC') = w.week) AS completed
    FROM w ORDER BY w.week`);

  const recentActivity = org.permissions.has('audit.view')
    ? await prisma.auditLog.findMany({
        where: { organizationId },
        orderBy: { createdAt: 'desc' },
        take: 8,
        select: { id: true, action: true, entityType: true, entityId: true, createdAt: true, actor: { select: { name: true } } },
      })
    : [];

  const count = (g: { _count: unknown }) => (g._count as { _all: number })._all;
  res.json({
    cards: {
      totalTargets,
      verifiedDomains,
      completedAssessments,
      activeAssessments,
      pendingApprovals,
      confirmedVulnerabilities,
      criticalFindings,
      unresolvedFindings,
      generatedReports,
    },
    findingsBySeverity: bySeverity.map((g) => ({ severity: g.severity, count: count(g) })),
    findingsByStatus: byStatus.map((g) => ({ status: g.status, count: count(g) })),
    targetsByStatus: targetsByStatus.map((g) => ({ status: g.status, count: count(g) })),
    assessmentActivity: weeks.map((w) => ({ week: w.week.toISOString().slice(0, 10), created: Number(w.created), completed: Number(w.completed) })),
    recentActivity,
  });
});
