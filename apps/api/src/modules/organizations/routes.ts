import { prisma } from '@paymentproof/database';
import { randomToken } from '@paymentproof/security-utils';
import { ROLE_DEFINITIONS } from '@paymentproof/shared-types';
import { addMemberSchema, createOrganizationSchema, updateMemberSchema, updateOrganizationSchema } from '@paymentproof/validation';
import { Router } from 'express';
import { audit } from '../../lib/audit';
import { requireUser, tenant } from '../../lib/context';
import { conflict, notFound, unprocessable } from '../../lib/errors';
import { parse } from '../../lib/validate';
import { requireAuth, requireMfa, requireOrg, requirePermission } from '../../middleware/auth';

export const organizationsRouter = Router();
organizationsRouter.use(requireAuth());

function slugify(name: string): string {
  const base = name
    .normalize('NFKD')
    .replace(/[̀-ͯ]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40);
  return `${base || 'org'}-${randomToken(4).toLowerCase().replace(/[^a-z0-9]/g, '').slice(0, 5)}`;
}

/** Organizations the caller belongs to. */
organizationsRouter.get('/', async (req, res) => {
  const user = requireUser(req);
  const memberships = await prisma.organizationMember.findMany({
    where: { userId: user.id },
    include: { organization: true },
    orderBy: { createdAt: 'asc' },
  });
  res.json({
    items: memberships.map((m) => ({ id: m.organization.id, name: m.organization.name, slug: m.organization.slug, plan: m.organization.plan, role: m.roleKey })),
  });
});

organizationsRouter.post('/', async (req, res) => {
  const user = requireUser(req);
  const input = parse(createOrganizationSchema, req.body);
  const org = await prisma.$transaction(async (tx) => {
    const created = await tx.organization.create({ data: { name: input.name, slug: slugify(input.name) } });
    await tx.organizationMember.create({ data: { organizationId: created.id, userId: user.id, roleKey: 'OWNER' } });
    // SaaS billing record: deliberately separate from any payment-testing data.
    await tx.subscription.create({ data: { organizationId: created.id, plan: 'STARTER', status: 'TRIALING' } });
    await audit(req, { action: 'organization.created', entityType: 'Organization', entityId: created.id, organizationId: created.id }, tx);
    return created;
  });
  res.status(201).json({ organization: { id: org.id, name: org.name, slug: org.slug, plan: org.plan, role: 'OWNER' } });
});

organizationsRouter.get('/:orgId', requireOrg, async (req, res) => {
  const { org } = tenant(req);
  const o = await prisma.organization.findUniqueOrThrow({
    where: { id: org.id },
    include: { subscription: true, _count: { select: { members: true, targets: true, assessments: true } } },
  });
  res.json({
    organization: {
      id: o.id,
      name: o.name,
      slug: o.slug,
      plan: o.plan,
      dataRetentionDays: o.dataRetentionDays,
      createdAt: o.createdAt,
      subscription: o.subscription ? { plan: o.subscription.plan, status: o.subscription.status } : null,
      counts: o._count,
      role: org.role,
    },
  });
});

organizationsRouter.patch('/:orgId', requireOrg, requirePermission('org.settings.manage'), async (req, res) => {
  const { org } = tenant(req);
  const input = parse(updateOrganizationSchema, req.body);
  const updated = await prisma.organization.update({ where: { id: org.id }, data: input });
  await audit(req, { action: 'organization.updated', entityType: 'Organization', entityId: org.id, metadata: input });
  res.json({ organization: { id: updated.id, name: updated.name, dataRetentionDays: updated.dataRetentionDays } });
});

// ───────────────────────── Members ─────────────────────────

organizationsRouter.get('/:orgId/members', requireOrg, requirePermission('team.view'), async (req, res) => {
  const { org } = tenant(req);
  const members = await prisma.organizationMember.findMany({
    where: { organizationId: org.id },
    include: { user: { select: { id: true, name: true, email: true, mfaEnabled: true, lastLoginAt: true } } },
    orderBy: { createdAt: 'asc' },
  });
  res.json({
    items: members.map((m) => ({
      id: m.id,
      role: m.roleKey,
      roleName: ROLE_DEFINITIONS[m.roleKey as keyof typeof ROLE_DEFINITIONS]?.name ?? m.roleKey,
      joinedAt: m.createdAt,
      user: m.user,
    })),
  });
});

/**
 * Adds an existing PaymentProof user by email. Email invitations for people
 * without an account arrive with the notification service (Phase 7).
 */
organizationsRouter.post('/:orgId/members', requireOrg, requirePermission('team.manage'), requireMfa, async (req, res) => {
  const { org } = tenant(req);
  const input = parse(addMemberSchema, req.body);
  if (input.role === 'OWNER' && org.role !== 'OWNER') throw unprocessable('OWNER_ONLY', 'Only owners can add owners');
  const user = await prisma.user.findUnique({ where: { email: input.email }, select: { id: true } });
  if (!user) throw notFound('User account');
  const existing = await prisma.organizationMember.findUnique({ where: { organizationId_userId: { organizationId: org.id, userId: user.id } } });
  if (existing) throw conflict('ALREADY_MEMBER', 'This user is already a member');
  const member = await prisma.organizationMember.create({ data: { organizationId: org.id, userId: user.id, roleKey: input.role } });
  await audit(req, { action: 'member.added', entityType: 'OrganizationMember', entityId: member.id, metadata: { userId: user.id, role: input.role } });
  res.status(201).json({ member: { id: member.id, role: member.roleKey } });
});

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

organizationsRouter.patch('/:orgId/members/:memberId', requireOrg, requirePermission('team.manage'), requireMfa, async (req, res) => {
  if (!UUID_RE.test(req.params.memberId)) throw notFound('Member');
  const { org } = tenant(req);
  const input = parse(updateMemberSchema, req.body);
  const member = await prisma.organizationMember.findFirst({ where: { id: req.params.memberId, organizationId: org.id } });
  if (!member) throw notFound('Member');
  if ((input.role === 'OWNER' || member.roleKey === 'OWNER') && org.role !== 'OWNER') {
    throw unprocessable('OWNER_ONLY', 'Only owners can change owner roles');
  }
  if (member.roleKey === 'OWNER' && input.role !== 'OWNER') await assertNotLastOwner(org.id);
  const updated = await prisma.organizationMember.update({ where: { id: member.id }, data: { roleKey: input.role } });
  await audit(req, { action: 'member.role_changed', entityType: 'OrganizationMember', entityId: member.id, metadata: { from: member.roleKey, to: input.role } });
  res.json({ member: { id: updated.id, role: updated.roleKey } });
});

organizationsRouter.delete('/:orgId/members/:memberId', requireOrg, requirePermission('team.manage'), requireMfa, async (req, res) => {
  if (!UUID_RE.test(req.params.memberId)) throw notFound('Member');
  const { org } = tenant(req);
  const member = await prisma.organizationMember.findFirst({ where: { id: req.params.memberId, organizationId: org.id } });
  if (!member) throw notFound('Member');
  if (member.roleKey === 'OWNER') {
    if (org.role !== 'OWNER') throw unprocessable('OWNER_ONLY', 'Only owners can remove owners');
    await assertNotLastOwner(org.id);
  }
  await prisma.organizationMember.delete({ where: { id: member.id } });
  await audit(req, { action: 'member.removed', entityType: 'OrganizationMember', entityId: member.id, metadata: { userId: member.userId } });
  res.status(204).end();
});

async function assertNotLastOwner(orgId: string) {
  const owners = await prisma.organizationMember.count({ where: { organizationId: orgId, roleKey: 'OWNER' } });
  if (owners <= 1) throw unprocessable('LAST_OWNER', 'An organization must keep at least one owner');
}
