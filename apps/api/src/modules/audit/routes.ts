import { prisma, type Prisma } from '@paymentproof/database';
import { auditListQuerySchema } from '@paymentproof/validation';
import { Router } from 'express';
import { tenant } from '../../lib/context';
import { pageArgs, parse } from '../../lib/validate';
import { requireAuth, requireOrg, requirePermission } from '../../middleware/auth';

export const auditRouter = Router();
auditRouter.use(requireAuth(), requireOrg, requirePermission('audit.view'));

auditRouter.get('/', async (req, res) => {
  const { org } = tenant(req);
  const q = parse(auditListQuerySchema, req.query);
  const where: Prisma.AuditLogWhereInput = {
    organizationId: org.id,
    ...(q.action ? { action: { startsWith: q.action } } : {}),
    ...(q.q ? { OR: [{ action: { contains: q.q, mode: 'insensitive' } }, { entityType: { contains: q.q, mode: 'insensitive' } }] } : {}),
  };
  const [items, total] = await prisma.$transaction([
    prisma.auditLog.findMany({
      where,
      orderBy: { createdAt: 'desc' },
      include: { actor: { select: { id: true, name: true } } },
      ...pageArgs(q.page, q.pageSize),
    }),
    prisma.auditLog.count({ where }),
  ]);
  // ipHash is an internal correlation key; not exposed.
  res.json({
    items: items.map(({ ipHash: _ip, ...rest }) => rest),
    page: q.page,
    pageSize: q.pageSize,
    total,
  });
});
