import { prisma, type Assessment, type Prisma } from '@paymentproof/database';
import { canonicalJson, isPatternWithinScope, NetworkPolicyError, normalizeHostPattern, randomToken, sha256Hex } from '@paymentproof/security-utils';
import { TEST_METHOD_INFO } from '@paymentproof/shared-types';
import { approveAssessmentSchema, assessmentListQuerySchema, createAssessmentSchema } from '@paymentproof/validation';
import { Router } from 'express';
import { config } from '../../config/env';
import { audit } from '../../lib/audit';
import { tenant } from '../../lib/context';
import { notFound, unprocessable } from '../../lib/errors';
import { logger } from '../../lib/logger';
import { pageArgs, parse } from '../../lib/validate';
import { requireAuth, requireMfa, requireOrg, requirePermission } from '../../middleware/auth';
import { expireStaleTargets } from '../targets/routes';
import { runAssessment } from './engine';

export const assessmentsRouter = Router();
assessmentsRouter.use(requireAuth(), requireOrg);

const ACTIVE = ['PENDING_APPROVAL', 'APPROVED', 'RUNNING'] as const;
const PRODUCTION_MAX_RATE = 60;
const START_GRACE_MS = 5 * 60_000;

/** Lazily expire assessments past their window, cancelling outstanding jobs. */
export async function expireStaleAssessments(organizationId: string) {
  const now = new Date();
  const stale = await prisma.assessment.findMany({
    where: { organizationId, status: { in: [...ACTIVE] }, expiresAt: { lt: now } },
    select: { id: true },
  });
  if (!stale.length) return;
  const ids = stale.map((s) => s.id);
  await prisma.$transaction([
    prisma.assessment.updateMany({ where: { id: { in: ids } }, data: { status: 'EXPIRED', completedAt: now } }),
    prisma.scanJob.updateMany({ where: { assessmentId: { in: ids }, status: { in: ['QUEUED', 'RUNNING'] } }, data: { status: 'CANCELLED', finishedAt: now } }),
  ]);
}

async function loadAssessment(organizationId: string, id: string): Promise<Assessment> {
  if (!/^[0-9a-f-]{36}$/i.test(id)) throw notFound('Assessment');
  await expireStaleAssessments(organizationId);
  const a = await prisma.assessment.findFirst({ where: { id, organizationId } });
  if (!a) throw notFound('Assessment');
  return a;
}

function reference(): string {
  const year = new Date().getUTCFullYear();
  return `PP-${year}-${randomToken(6).replace(/[^A-Za-z0-9]/g, '').slice(0, 6).toUpperCase()}`;
}

const detailInclude = {
  target: { select: { id: true, domain: true, displayDomain: true, businessName: true, environment: true, status: true } },
  owner: { select: { id: true, name: true } },
  approvedBy: { select: { id: true, name: true } },
  scopeRules: { orderBy: { createdAt: 'asc' } },
  scanJobs: { orderBy: { createdAt: 'asc' } },
  authorizationRecord: { select: { id: true, attestationHash: true, validFrom: true, validUntil: true, revokedAt: true, authorizerName: true, authorizerTitle: true } },
  _count: { select: { findings: true, evidence: true, reports: true } },
} satisfies Prisma.AssessmentInclude;

// ───────────────────────── list / create / read ─────────────────────────

assessmentsRouter.get('/', requirePermission('assessment.view'), async (req, res) => {
  const { org } = tenant(req);
  const q = parse(assessmentListQuerySchema, req.query);
  await expireStaleAssessments(org.id);
  const where: Prisma.AssessmentWhereInput = {
    organizationId: org.id,
    ...(q.status ? { status: q.status } : {}),
    ...(q.targetId ? { targetId: q.targetId } : {}),
    ...(q.q ? { OR: [{ name: { contains: q.q, mode: 'insensitive' } }, { reference: { contains: q.q, mode: 'insensitive' } }] } : {}),
  };
  const [items, total] = await prisma.$transaction([
    prisma.assessment.findMany({
      where,
      orderBy: { createdAt: 'desc' },
      include: { target: { select: { id: true, displayDomain: true, environment: true } }, owner: { select: { name: true } }, _count: { select: { findings: true } } },
      ...pageArgs(q.page, q.pageSize),
    }),
    prisma.assessment.count({ where }),
  ]);
  res.json({ items, page: q.page, pageSize: q.pageSize, total });
});

assessmentsRouter.post('/', requirePermission('assessment.create'), async (req, res) => {
  const { user, org } = tenant(req);
  const input = parse(createAssessmentSchema, req.body);
  await expireStaleTargets(org.id);

  const target = await prisma.target.findFirst({ where: { id: input.targetId, organizationId: org.id } });
  if (!target) throw notFound('Target');

  // 1. Target must carry an approval at (at least) the requested level.
  const required = input.mode === 'DEEP' ? ['APPROVED_DEEP'] : ['APPROVED_PASSIVE', 'APPROVED_DEEP'];
  if (!required.includes(target.status)) {
    throw unprocessable('TARGET_NOT_APPROVED', `Target must be approved for ${input.mode === 'DEEP' ? 'deep testing' : 'passive scanning'} (current status: ${target.status})`);
  }
  const targetAuth = await prisma.authorizationRecord.findFirst({
    where: { targetId: target.id, kind: { in: input.mode === 'DEEP' ? ['TARGET_DEEP'] : ['TARGET_PASSIVE', 'TARGET_DEEP'] }, revokedAt: null, validUntil: { gt: new Date() } },
    orderBy: { createdAt: 'desc' },
  });
  if (!targetAuth) throw unprocessable('NO_ACTIVE_AUTHORIZATION', 'The target has no active owner authorization');

  // 2. Methods must fit the mode; state-changing methods never touch production.
  const methods = Array.from(new Set(input.allowedMethods));
  const tooDeep = methods.filter((m) => TEST_METHOD_INFO[m].requires === 'DEEP' && input.mode !== 'DEEP');
  if (tooDeep.length) throw unprocessable('METHOD_REQUIRES_DEEP', `These methods require a deep assessment: ${tooDeep.join(', ')}`);
  if (target.environment === 'PRODUCTION') {
    const unsafe = methods.filter((m) => TEST_METHOD_INFO[m].stateChanging);
    if (unsafe.length) {
      throw unprocessable('PRODUCTION_STATE_CHANGE_FORBIDDEN', `State-changing methods are not permitted against production: ${unsafe.join(', ')}. Use a staging or lab environment.`);
    }
    if (input.rateLimitPerMinute > PRODUCTION_MAX_RATE) {
      throw unprocessable('RATE_LIMIT_TOO_HIGH', `Production assessments are limited to ${PRODUCTION_MAX_RATE} requests/minute`);
    }
  }

  // 3. Scope must sit inside the target's approved scope.
  let include: string[];
  let exclude: string[];
  try {
    include = Array.from(new Set(input.includeScope.map(normalizeHostPattern)));
    exclude = Array.from(new Set(input.excludeScope.map(normalizeHostPattern)));
  } catch (e) {
    throw unprocessable('INVALID_SCOPE', e instanceof NetworkPolicyError ? e.message : 'Invalid scope pattern');
  }
  const outside = include.filter((p) => !isPatternWithinScope(p, target.approvedScope));
  if (outside.length) {
    throw unprocessable('SCOPE_OUTSIDE_TARGET', `Scope exceeds the target's approved scope: ${outside.join(', ')}`, { outside });
  }

  // 4. Window must fall inside the owner authorization.
  if (input.startsAt.getTime() < Date.now() - START_GRACE_MS) throw unprocessable('INVALID_WINDOW', 'The start time is in the past');
  if (input.expiresAt > targetAuth.validUntil) {
    throw unprocessable('INVALID_WINDOW', `The window must end before the owner authorization expires (${targetAuth.validUntil.toISOString()})`);
  }

  const assessment = await prisma.$transaction(async (tx) => {
    const a = await tx.assessment.create({
      data: {
        organizationId: org.id,
        targetId: target.id,
        ownerId: user.id,
        reference: reference(),
        name: input.name,
        mode: input.mode,
        environment: target.environment,
        allowedMethods: methods,
        rateLimitPerMinute: input.rateLimitPerMinute,
        maxConcurrency: input.maxConcurrency,
        startsAt: input.startsAt,
        expiresAt: input.expiresAt,
        notes: input.notes,
        scopeRules: {
          create: [...include.map((hostPattern) => ({ type: 'INCLUDE' as const, hostPattern })), ...exclude.map((hostPattern) => ({ type: 'EXCLUDE' as const, hostPattern }))],
        },
      },
      include: detailInclude,
    });
    await audit(req, { action: 'assessment.created', entityType: 'Assessment', entityId: a.id, metadata: { reference: a.reference, mode: a.mode, methods, include, exclude } }, tx);
    return a;
  });
  res.status(201).json({ assessment });
});

assessmentsRouter.get('/:id', requirePermission('assessment.view'), async (req, res) => {
  const { org } = tenant(req);
  await loadAssessment(org.id, req.params.id!);
  const assessment = await prisma.assessment.findFirstOrThrow({ where: { id: req.params.id, organizationId: org.id }, include: detailInclude });
  res.json({ assessment });
});

assessmentsRouter.get('/:id/status', requirePermission('assessment.view'), async (req, res) => {
  const { org } = tenant(req);
  const a = await loadAssessment(org.id, req.params.id!);
  const jobs = await prisma.scanJob.findMany({ where: { assessmentId: a.id }, select: { id: true, method: true, status: true, progress: true, error: true, startedAt: true, finishedAt: true } });
  const done = jobs.filter((j) => ['SUCCEEDED', 'FAILED', 'CANCELLED'].includes(j.status)).length;
  res.json({ status: a.status, startedAt: a.startedAt, completedAt: a.completedAt, progress: jobs.length ? Math.round((done / jobs.length) * 100) : 0, jobs });
});

assessmentsRouter.get('/:id/results', requirePermission('assessment.view'), async (req, res) => {
  const { org } = tenant(req);
  const a = await loadAssessment(org.id, req.params.id!);
  const [results, findings] = await prisma.$transaction([
    prisma.scanResult.findMany({
      where: { organizationId: org.id, scanJob: { assessmentId: a.id } },
      include: { scanJob: { select: { id: true, method: true, status: true, finishedAt: true } } },
      orderBy: { createdAt: 'asc' },
    }),
    prisma.finding.findMany({
      where: { organizationId: org.id, assessmentId: a.id },
      orderBy: [{ severity: 'asc' }, { createdAt: 'asc' }],
    }),
  ]);
  res.json({ results, findings });
});

// ───────────────────────── lifecycle ─────────────────────────

assessmentsRouter.post('/:id/approve', requirePermission('assessment.approve'), requireMfa, async (req, res) => {
  const { user, org } = tenant(req);
  const a = await loadAssessment(org.id, req.params.id!);
  const { attestationText } = parse(approveAssessmentSchema, req.body);
  if (a.status !== 'PENDING_APPROVAL') throw unprocessable('INVALID_STATE', `Cannot approve an assessment in status ${a.status}`);

  await expireStaleTargets(org.id);
  const target = await prisma.target.findUniqueOrThrow({ where: { id: a.targetId } });
  const okStatus = a.mode === 'DEEP' ? ['APPROVED_DEEP'] : ['APPROVED_PASSIVE', 'APPROVED_DEEP'];
  if (!okStatus.includes(target.status)) throw unprocessable('TARGET_NOT_APPROVED', `Target is no longer approved (status: ${target.status})`);

  const rules = await prisma.assessmentScope.findMany({ where: { assessmentId: a.id } });
  const now = new Date();
  const scopeSnapshot = {
    reference: a.reference,
    target: { id: target.id, domain: target.domain, environment: target.environment },
    mode: a.mode,
    include: rules.filter((r) => r.type === 'INCLUDE').map((r) => r.hostPattern),
    exclude: rules.filter((r) => r.type === 'EXCLUDE').map((r) => r.hostPattern),
    rateLimitPerMinute: a.rateLimitPerMinute,
    maxConcurrency: a.maxConcurrency,
    window: { startsAt: a.startsAt.toISOString(), expiresAt: a.expiresAt.toISOString() },
  };
  const attestationHash = sha256Hex(canonicalJson({ assessmentId: a.id, approvedById: user.id, attestationText, scopeSnapshot, allowedMethods: a.allowedMethods, approvedAt: now.toISOString() }));

  const updated = await prisma.$transaction(async (tx) => {
    const record = await tx.authorizationRecord.create({
      data: {
        organizationId: org.id,
        targetId: target.id,
        authorizedById: user.id,
        kind: 'ASSESSMENT',
        authorizerName: user.name,
        authorizerTitle: org.role,
        attestationText,
        attestationHash,
        scopeSnapshot,
        allowedMethods: a.allowedMethods,
        validFrom: a.startsAt,
        validUntil: a.expiresAt,
      },
    });
    // Conditional update guards against a concurrent approve/cancel.
    const { count } = await tx.assessment.updateMany({
      where: { id: a.id, status: 'PENDING_APPROVAL' },
      data: { status: 'APPROVED', approvedById: user.id, approvedAt: now, authorizationRecordId: record.id },
    });
    if (count !== 1) throw unprocessable('INVALID_STATE', 'Assessment state changed; reload and try again');
    await audit(req, { action: 'assessment.approved', entityType: 'Assessment', entityId: a.id, metadata: { authorizationId: record.id, attestationHash, selfApproved: a.ownerId === user.id } }, tx);
    return tx.assessment.findUniqueOrThrow({ where: { id: a.id }, include: detailInclude });
  });
  res.json({ assessment: updated });
});

assessmentsRouter.post('/:id/start', requirePermission('assessment.execute'), async (req, res) => {
  const { org } = tenant(req);
  const a = await loadAssessment(org.id, req.params.id!);
  if (a.status !== 'APPROVED') throw unprocessable('INVALID_STATE', `Only approved assessments can start (status: ${a.status})`);
  const now = new Date();
  if (now < a.startsAt) throw unprocessable('OUTSIDE_WINDOW', `The approved window opens at ${a.startsAt.toISOString()}`);

  await expireStaleTargets(org.id);
  const target = await prisma.target.findUniqueOrThrow({ where: { id: a.targetId } });
  const okStatus = a.mode === 'DEEP' ? ['APPROVED_DEEP'] : ['APPROVED_PASSIVE', 'APPROVED_DEEP'];
  if (!okStatus.includes(target.status)) throw unprocessable('TARGET_NOT_APPROVED', `Target is no longer approved (status: ${target.status})`);
  const record = a.authorizationRecordId ? await prisma.authorizationRecord.findUnique({ where: { id: a.authorizationRecordId } }) : null;
  if (!record || record.revokedAt) throw unprocessable('AUTHORIZATION_REVOKED', 'The assessment authorization is missing or revoked');

  const updated = await prisma.$transaction(async (tx) => {
    const { count } = await tx.assessment.updateMany({ where: { id: a.id, status: 'APPROVED' }, data: { status: 'RUNNING', startedAt: now } });
    if (count !== 1) throw unprocessable('INVALID_STATE', 'Assessment state changed; reload and try again');
    // One job per method; dedupeKey makes start idempotent.
    await tx.scanJob.createMany({
      data: a.allowedMethods.map((method) => ({ organizationId: org.id, assessmentId: a.id, method, dedupeKey: `${a.id}:${method}` })),
      skipDuplicates: true,
    });
    await audit(req, { action: 'assessment.started', entityType: 'Assessment', entityId: a.id, metadata: { methods: a.allowedMethods } }, tx);
    return tx.assessment.findUniqueOrThrow({ where: { id: a.id }, include: detailInclude });
  });
  res.json({ assessment: updated });
  // Fire-and-forget: this deployment runs no separate worker process (see engine.ts).
  // Tests disable this and invoke runAssessment() explicitly for deterministic ordering.
  if (config().AUTO_RUN_ASSESSMENTS) {
    runAssessment(a.id).catch((err) => logger.error({ err, assessmentId: a.id }, 'assessment execution failed'));
  }
});

assessmentsRouter.post('/:id/cancel', requirePermission('assessment.execute'), async (req, res) => {
  const { org } = tenant(req);
  const a = await loadAssessment(org.id, req.params.id!);
  if (!(ACTIVE as readonly string[]).includes(a.status)) throw unprocessable('INVALID_STATE', `Cannot cancel an assessment in status ${a.status}`);
  const now = new Date();
  const updated = await prisma.$transaction(async (tx) => {
    await tx.assessment.update({ where: { id: a.id }, data: { status: 'CANCELLED', completedAt: now } });
    await tx.scanJob.updateMany({ where: { assessmentId: a.id, status: { in: ['QUEUED', 'RUNNING'] } }, data: { status: 'CANCELLED', finishedAt: now } });
    await audit(req, { action: 'assessment.cancelled', entityType: 'Assessment', entityId: a.id }, tx);
    return tx.assessment.findUniqueOrThrow({ where: { id: a.id }, include: detailInclude });
  });
  res.json({ assessment: updated });
});
