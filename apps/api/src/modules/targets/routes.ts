import { prisma, type Prisma, type Target, type TargetStatus } from '@paymentproof/database';
import {
  canonicalJson,
  hostToUnicode,
  isPatternWithinScope,
  NetworkPolicyError,
  normalizeHost,
  normalizeHostPattern,
  randomToken,
  sha256Hex,
} from '@paymentproof/security-utils';
import { PASSIVE_METHODS, TEST_METHODS } from '@paymentproof/shared-types';
import { approveTargetSchema, createTargetSchema, startVerificationSchema, targetListQuerySchema, updateTargetSchema } from '@paymentproof/validation';
import { Router } from 'express';
import ipaddr from 'ipaddr.js';
import { config } from '../../config/env';
import { audit } from '../../lib/audit';
import { tenant } from '../../lib/context';
import { conflict, notFound, unprocessable } from '../../lib/errors';
import { isLabHostAllowed } from '../../lib/network';
import { pageArgs, parse } from '../../lib/validate';
import { requireAuth, requireMfa, requireOrg, requirePermission } from '../../middleware/auth';
import { verificationLimiter } from '../../middleware/rate-limit';
import { labMerchantRouter } from '../lab-merchant/routes';
import { checkVerification, instructionsFor } from './verification';

export const targetsRouter = Router();
targetsRouter.use(requireAuth(), requireOrg);
targetsRouter.use('/:id/lab-merchant', labMerchantRouter);

const VERIFICATION_CHALLENGE_DAYS = 7;
const MAX_AUTHORIZATION_DAYS = 366;
const VERIFIED_STATES: TargetStatus[] = ['VERIFIED', 'APPROVED_PASSIVE', 'APPROVED_DEEP'];

/** Lazily expire targets whose ownership verification has lapsed. */
export async function expireStaleTargets(organizationId: string) {
  await prisma.target.updateMany({
    where: { organizationId, status: { in: VERIFIED_STATES }, verificationExpiresAt: { lt: new Date() } },
    data: { status: 'EXPIRED' },
  });
}

async function loadTarget(organizationId: string, id: string): Promise<Target> {
  if (!/^[0-9a-f-]{36}$/i.test(id)) throw notFound('Target');
  await expireStaleTargets(organizationId);
  const target = await prisma.target.findFirst({ where: { id, organizationId } });
  if (!target) throw notFound('Target');
  return target;
}

function serialize(t: Target & { verifications?: Prisma.DomainVerificationGetPayload<object>[] }) {
  const pending = t.verifications?.find((v) => v.status === 'PENDING' && v.expiresAt > new Date());
  return {
    id: t.id,
    url: t.url,
    domain: t.domain,
    displayDomain: t.displayDomain,
    businessName: t.businessName,
    websitePlatform: t.websitePlatform,
    ecommercePlatform: t.ecommercePlatform,
    paymentProvider: t.paymentProvider,
    environment: t.environment,
    status: t.status,
    approvedScope: t.approvedScope,
    ownerAuthorizerName: t.ownerAuthorizerName,
    ownerAuthorizerTitle: t.ownerAuthorizerTitle,
    assessmentContactName: t.assessmentContactName,
    assessmentContactEmail: t.assessmentContactEmail,
    verifiedAt: t.verifiedAt,
    verificationExpiresAt: t.verificationExpiresAt,
    createdAt: t.createdAt,
    updatedAt: t.updatedAt,
    pendingVerification: pending
      ? { id: pending.id, attempts: pending.attempts, lastCheckedAt: pending.lastCheckedAt, failureReason: pending.failureReason, instructions: instructionsFor(t, pending) }
      : null,
  };
}

// ───────────────────────── list / create / read ─────────────────────────

targetsRouter.get('/', requirePermission('target.view'), async (req, res) => {
  const { org } = tenant(req);
  const q = parse(targetListQuerySchema, req.query);
  await expireStaleTargets(org.id);
  const where: Prisma.TargetWhereInput = {
    organizationId: org.id,
    ...(q.status ? { status: q.status } : {}),
    ...(q.environment ? { environment: q.environment } : {}),
    ...(q.q
      ? { OR: [{ domain: { contains: q.q, mode: 'insensitive' } }, { businessName: { contains: q.q, mode: 'insensitive' } }, { displayDomain: { contains: q.q, mode: 'insensitive' } }] }
      : {}),
  };
  const [items, total] = await prisma.$transaction([
    prisma.target.findMany({ where, orderBy: { createdAt: 'desc' }, ...pageArgs(q.page, q.pageSize) }),
    prisma.target.count({ where }),
  ]);
  res.json({ items: items.map((t) => serialize(t)), page: q.page, pageSize: q.pageSize, total });
});

targetsRouter.post('/', requirePermission('target.create'), async (req, res) => {
  const { user, org } = tenant(req);
  const input = parse(createTargetSchema, req.body);

  const url = new URL(input.url);
  let domain: string;
  try {
    domain = normalizeHost(url.hostname);
  } catch {
    throw unprocessable('INVALID_DOMAIN', 'The website host name is not valid');
  }
  const isIp = ipaddr.isValid(domain);

  if (input.environment === 'LOCAL_LAB') {
    if (!config().ALLOW_LOCAL_LAB) throw unprocessable('LAB_MODE_DISABLED', 'Local-lab targets are disabled on this deployment');
    if (!isLabHostAllowed(domain)) {
      throw unprocessable('LAB_HOST_NOT_ALLOWED', `Local-lab targets must use an allow-listed lab host (${config().LAB_ALLOWED_HOSTS.join(', ')})`);
    }
  } else {
    if (isIp) throw unprocessable('IP_TARGET_NOT_ALLOWED', 'Register a domain name; IP addresses cannot be ownership-verified');
    if (domain === 'localhost' || domain.endsWith('.localhost') || domain.endsWith('.local') || !domain.includes('.')) {
      throw unprocessable('NON_PUBLIC_DOMAIN', 'Use the LOCAL_LAB environment for local or private hosts');
    }
    if (url.protocol !== 'https:' && input.environment === 'PRODUCTION') {
      throw unprocessable('HTTPS_REQUIRED', 'Production targets must use https://');
    }
  }

  // Scope may only cover the target host and its sub-domains.
  const ownScope = isIp || domain === 'localhost' ? [domain] : [domain, `*.${domain}`];
  let scope: string[];
  try {
    scope = Array.from(new Set((input.approvedScope?.length ? input.approvedScope : [domain]).map(normalizeHostPattern)));
  } catch (e) {
    throw unprocessable('INVALID_SCOPE', e instanceof NetworkPolicyError ? e.message : 'Invalid scope pattern');
  }
  const outside = scope.filter((p) => !isPatternWithinScope(p, ownScope));
  if (outside.length) {
    throw unprocessable('SCOPE_OUTSIDE_DOMAIN', `Scope must stay within ${domain}: ${outside.join(', ')}`, { outside });
  }

  const exists = await prisma.target.findUnique({
    where: { organizationId_domain_environment: { organizationId: org.id, domain, environment: input.environment } },
    select: { id: true },
  });
  if (exists) throw conflict('TARGET_EXISTS', 'This domain is already registered for that environment');

  const target = await prisma.target.create({
    data: {
      organizationId: org.id,
      url: url.origin,
      domain,
      displayDomain: hostToUnicode(domain),
      businessName: input.businessName,
      websitePlatform: input.websitePlatform,
      ecommercePlatform: input.ecommercePlatform,
      paymentProvider: input.paymentProvider,
      environment: input.environment,
      approvedScope: scope,
      ownerAuthorizerName: input.ownerAuthorizerName,
      ownerAuthorizerTitle: input.ownerAuthorizerTitle,
      assessmentContactName: input.assessmentContactName,
      assessmentContactEmail: input.assessmentContactEmail,
      createdById: user.id,
    },
  });
  await audit(req, {
    action: 'target.created',
    entityType: 'Target',
    entityId: target.id,
    metadata: { domain, environment: target.environment, scope, ownershipAttestation: true },
  });
  res.status(201).json({ target: serialize(target) });
});

targetsRouter.get('/:id', requirePermission('target.view'), async (req, res) => {
  const { org } = tenant(req);
  await loadTarget(org.id, req.params.id!);
  const target = await prisma.target.findFirstOrThrow({
    where: { id: req.params.id, organizationId: org.id },
    include: {
      verifications: { orderBy: { createdAt: 'desc' }, take: 10 },
      authorizations: { orderBy: { createdAt: 'desc' }, take: 10, include: { authorizedBy: { select: { name: true } } } },
      _count: { select: { assessments: true } },
    },
  });
  res.json({
    target: {
      ...serialize(target),
      assessmentCount: target._count.assessments,
      verifications: target.verifications.map((v) => ({
        id: v.id,
        method: v.method,
        status: v.status,
        attempts: v.attempts,
        failureReason: v.failureReason,
        lastCheckedAt: v.lastCheckedAt,
        verifiedAt: v.verifiedAt,
        expiresAt: v.expiresAt,
        createdAt: v.createdAt,
      })),
      authorizations: target.authorizations.map((a) => ({
        id: a.id,
        kind: a.kind,
        authorizerName: a.authorizerName,
        authorizerTitle: a.authorizerTitle,
        approvedBy: a.authorizedBy.name,
        attestationHash: a.attestationHash,
        validFrom: a.validFrom,
        validUntil: a.validUntil,
        revokedAt: a.revokedAt,
        createdAt: a.createdAt,
      })),
    },
  });
});

targetsRouter.patch('/:id', requirePermission('target.create'), async (req, res) => {
  const { org } = tenant(req);
  const target = await loadTarget(org.id, req.params.id!);
  const input = parse(updateTargetSchema, req.body);
  const updated = await prisma.target.update({ where: { id: target.id }, data: input });
  await audit(req, { action: 'target.updated', entityType: 'Target', entityId: target.id, metadata: { fields: Object.keys(input) } });
  res.json({ target: serialize(updated) });
});

// ───────────────────────── domain verification ─────────────────────────

targetsRouter.post('/:id/verify', requirePermission('target.verify'), async (req, res) => {
  const { org } = tenant(req);
  const target = await loadTarget(org.id, req.params.id!);
  if (target.status === 'SUSPENDED') throw unprocessable('TARGET_SUSPENDED', 'Reinstate the target before verifying it');
  const { method } = parse(startVerificationSchema, req.body);

  const verification = await prisma.$transaction(async (tx) => {
    await tx.domainVerification.updateMany({ where: { targetId: target.id, status: 'PENDING' }, data: { status: 'EXPIRED' } });
    const v = await tx.domainVerification.create({
      data: { targetId: target.id, method, token: randomToken(24), expiresAt: new Date(Date.now() + VERIFICATION_CHALLENGE_DAYS * 86400_000) },
    });
    if (!VERIFIED_STATES.includes(target.status)) {
      await tx.target.update({ where: { id: target.id }, data: { status: 'VERIFICATION_REQUIRED' } });
    }
    await audit(req, { action: 'target.verification.started', entityType: 'Target', entityId: target.id, metadata: { method } }, tx);
    return v;
  });
  res.status(201).json({ verification: { id: verification.id, status: verification.status, instructions: instructionsFor(target, verification) } });
});

targetsRouter.post('/:id/verify/check', verificationLimiter, requirePermission('target.verify'), async (req, res) => {
  const { org } = tenant(req);
  const target = await loadTarget(org.id, req.params.id!);
  const verification = await prisma.domainVerification.findFirst({
    where: { targetId: target.id, status: 'PENDING' },
    orderBy: { createdAt: 'desc' },
  });
  if (!verification) throw unprocessable('NO_PENDING_VERIFICATION', 'Start a verification first');
  if (verification.expiresAt <= new Date()) {
    await prisma.domainVerification.update({ where: { id: verification.id }, data: { status: 'EXPIRED' } });
    throw unprocessable('VERIFICATION_EXPIRED', 'This verification challenge expired. Start a new one.');
  }

  const outcome = await checkVerification(target, verification);
  const now = new Date();
  if (!outcome.ok) {
    await prisma.domainVerification.update({
      where: { id: verification.id },
      data: { attempts: { increment: 1 }, lastCheckedAt: now, failureReason: outcome.reason },
    });
    await audit(req, { action: 'target.verification.failed', entityType: 'Target', entityId: target.id, metadata: { method: verification.method, reason: outcome.reason } });
    return res.status(200).json({ verified: false, reason: outcome.reason });
  }

  const validUntil = new Date(now.getTime() + config().VERIFICATION_VALIDITY_DAYS * 86400_000);
  const updated = await prisma.$transaction(async (tx) => {
    await tx.domainVerification.update({
      where: { id: verification.id },
      data: { status: 'VERIFIED', attempts: { increment: 1 }, lastCheckedAt: now, verifiedAt: now, failureReason: null },
    });
    const t = await tx.target.update({
      where: { id: target.id },
      data: {
        verifiedAt: now,
        verificationExpiresAt: validUntil,
        // Re-verification of an approved target keeps its approval level.
        status: VERIFIED_STATES.includes(target.status) ? target.status : 'VERIFIED',
      },
    });
    await audit(req, { action: 'target.verification.succeeded', entityType: 'Target', entityId: target.id, metadata: { method: verification.method, validUntil } }, tx);
    return t;
  });
  res.json({ verified: true, target: serialize(updated) });
});

// ───────────────────────── authorization / lifecycle ─────────────────────────

targetsRouter.post('/:id/approve', requirePermission('target.approve'), requireMfa, async (req, res) => {
  const { user, org } = tenant(req);
  const target = await loadTarget(org.id, req.params.id!);
  const input = parse(approveTargetSchema, req.body);

  if (!VERIFIED_STATES.includes(target.status)) {
    throw unprocessable('TARGET_NOT_VERIFIED', 'Domain ownership must be verified before approval');
  }
  const now = new Date();
  if (input.validUntil <= now) throw unprocessable('INVALID_WINDOW', 'Authorization must end in the future');
  if (input.validUntil.getTime() - now.getTime() > MAX_AUTHORIZATION_DAYS * 86400_000) {
    throw unprocessable('INVALID_WINDOW', 'Authorization may last at most one year');
  }
  // An HTTP file proves control of one web host only; wider scope needs DNS proof.
  const lastVerified = await prisma.domainVerification.findFirst({ where: { targetId: target.id, status: 'VERIFIED' }, orderBy: { verifiedAt: 'desc' } });
  if (lastVerified?.method !== 'DNS_TXT' && target.approvedScope.some((p) => p !== target.domain)) {
    throw unprocessable('SCOPE_REQUIRES_DNS_VERIFICATION', 'Scope beyond the exact host requires DNS TXT verification');
  }

  const level = input.level;
  const allowedMethods = level === 'DEEP' ? [...TEST_METHODS] : [...PASSIVE_METHODS];
  const scopeSnapshot = { domain: target.domain, environment: target.environment, approvedScope: target.approvedScope, level };
  const attestationHash = sha256Hex(
    canonicalJson({
      targetId: target.id,
      organizationId: org.id,
      authorizedById: user.id,
      authorizerName: input.authorizerName,
      authorizerTitle: input.authorizerTitle,
      attestationText: input.attestationText,
      scopeSnapshot,
      allowedMethods,
      validFrom: now.toISOString(),
      validUntil: input.validUntil.toISOString(),
    }),
  );

  const result = await prisma.$transaction(async (tx) => {
    // A new approval supersedes earlier target-level authorizations.
    await tx.authorizationRecord.updateMany({
      where: { targetId: target.id, kind: { in: ['TARGET_PASSIVE', 'TARGET_DEEP'] }, revokedAt: null },
      data: { revokedAt: now },
    });
    const record = await tx.authorizationRecord.create({
      data: {
        organizationId: org.id,
        targetId: target.id,
        authorizedById: user.id,
        kind: level === 'DEEP' ? 'TARGET_DEEP' : 'TARGET_PASSIVE',
        authorizerName: input.authorizerName,
        authorizerTitle: input.authorizerTitle,
        attestationText: input.attestationText,
        attestationHash,
        scopeSnapshot,
        allowedMethods,
        validFrom: now,
        validUntil: input.validUntil,
      },
    });
    const t = await tx.target.update({ where: { id: target.id }, data: { status: level === 'DEEP' ? 'APPROVED_DEEP' : 'APPROVED_PASSIVE' } });
    await audit(req, { action: 'target.approved', entityType: 'Target', entityId: target.id, metadata: { level, authorizationId: record.id, attestationHash } }, tx);
    return { record, target: t };
  });
  res.json({ target: serialize(result.target), authorization: { id: result.record.id, attestationHash, validUntil: result.record.validUntil } });
});

targetsRouter.post('/:id/suspend', requirePermission('target.approve'), async (req, res) => {
  const { org } = tenant(req);
  const target = await loadTarget(org.id, req.params.id!);
  const now = new Date();
  const updated = await prisma.$transaction(async (tx) => {
    const t = await tx.target.update({ where: { id: target.id }, data: { status: 'SUSPENDED' } });
    await tx.authorizationRecord.updateMany({ where: { targetId: target.id, revokedAt: null }, data: { revokedAt: now } });
    const active = await tx.assessment.findMany({ where: { targetId: target.id, status: { in: ['PENDING_APPROVAL', 'APPROVED', 'RUNNING'] } }, select: { id: true } });
    const ids = active.map((a) => a.id);
    await tx.assessment.updateMany({ where: { id: { in: ids } }, data: { status: 'CANCELLED', completedAt: now } });
    await tx.scanJob.updateMany({ where: { assessmentId: { in: ids }, status: { in: ['QUEUED', 'RUNNING'] } }, data: { status: 'CANCELLED', finishedAt: now } });
    await audit(req, { action: 'target.suspended', entityType: 'Target', entityId: target.id, metadata: { cancelledAssessments: ids.length } }, tx);
    return t;
  });
  res.json({ target: serialize(updated) });
});

targetsRouter.post('/:id/reinstate', requirePermission('target.approve'), async (req, res) => {
  const { org } = tenant(req);
  const target = await loadTarget(org.id, req.params.id!);
  if (target.status !== 'SUSPENDED') throw unprocessable('NOT_SUSPENDED', 'Target is not suspended');
  const stillVerified = target.verificationExpiresAt && target.verificationExpiresAt > new Date();
  const updated = await prisma.target.update({ where: { id: target.id }, data: { status: stillVerified ? 'VERIFIED' : 'VERIFICATION_REQUIRED' } });
  await audit(req, { action: 'target.reinstated', entityType: 'Target', entityId: target.id });
  res.json({ target: serialize(updated) });
});
