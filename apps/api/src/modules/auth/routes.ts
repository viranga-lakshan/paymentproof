import { prisma } from '@paymentproof/database';
import { generateTotpSecret, totpUri, verifyTotp } from '@paymentproof/security-utils';
import { ROLE_DEFINITIONS, type OrgRole } from '@paymentproof/shared-types';
import { disableMfaSchema, loginSchema, mfaCodeSchema, registerSchema } from '@paymentproof/validation';
import { Router, type Request } from 'express';
import { audit } from '../../lib/audit';
import { requireUser } from '../../lib/context';
import { AppError, badRequest, conflict, unauthorized } from '../../lib/errors';
import { burnPasswordCheck, hashPassword, secretBox, verifyPassword } from '../../lib/security';
import { clearSessionCookie, createSession } from '../../lib/session';
import { parse } from '../../lib/validate';
import { requireAuth } from '../../middleware/auth';
import { ensureCsrfCookie } from '../../middleware/core';
import { authLimiter } from '../../middleware/rate-limit';

const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60_000;
const INVALID_CREDENTIALS = 'Invalid email or password';

export const authRouter = Router();

authRouter.get('/csrf', (req, res) => {
  res.json({ csrfToken: ensureCsrfCookie(req, res) });
});

authRouter.post('/register', authLimiter, async (req, res) => {
  const input = parse(registerSchema, req.body);
  const existing = await prisma.user.findUnique({ where: { email: input.email }, select: { id: true } });
  if (existing) throw conflict('EMAIL_IN_USE', 'An account with this email already exists');
  const user = await prisma.user.create({
    data: { email: input.email, name: input.name, passwordHash: await hashPassword(input.password) },
  });
  await createSession(res, user.id, { mfaVerified: false, userAgent: req.header('user-agent') });
  await audit(req, { action: 'auth.register', entityType: 'User', entityId: user.id, actorId: user.id });
  res.status(201).json({ user: publicUser(user), mfaRequired: false });
});

authRouter.post('/login', authLimiter, async (req, res) => {
  const input = parse(loginSchema, req.body);
  const user = await prisma.user.findUnique({ where: { email: input.email } });
  if (!user) {
    await burnPasswordCheck(input.password);
    await audit(req, { action: 'auth.login.failed', entityType: 'User', metadata: { reason: 'unknown_account' } });
    throw unauthorized(INVALID_CREDENTIALS);
  }
  if (user.lockedUntil && user.lockedUntil > new Date()) {
    await audit(req, { action: 'auth.login.blocked', entityType: 'User', entityId: user.id, actorId: user.id });
    throw new AppError(423, 'ACCOUNT_LOCKED', 'Account temporarily locked after repeated failed attempts. Try again later.');
  }
  if (!(await verifyPassword(user.passwordHash, input.password))) {
    await registerFailure(req, user.id, user.failedLoginCount, 'bad_password');
    throw unauthorized(INVALID_CREDENTIALS);
  }
  await prisma.user.update({
    where: { id: user.id },
    data: { failedLoginCount: 0, lockedUntil: null, ...(user.mfaEnabled ? {} : { lastLoginAt: new Date() }) },
  });
  await createSession(res, user.id, { mfaVerified: false, userAgent: req.header('user-agent') });
  await audit(req, {
    action: user.mfaEnabled ? 'auth.login.mfa_challenge' : 'auth.login.success',
    entityType: 'User',
    entityId: user.id,
    actorId: user.id,
  });
  res.json({ user: publicUser(user), mfaRequired: user.mfaEnabled });
});

authRouter.post('/logout', requireAuth({ allowPendingMfa: true }), async (req, res) => {
  await prisma.session.update({ where: { id: req.ctx.session!.id }, data: { revokedAt: new Date() } });
  clearSessionCookie(res);
  await audit(req, { action: 'auth.logout', entityType: 'User', entityId: req.ctx.user!.id });
  res.status(204).end();
});

authRouter.get('/me', requireAuth({ allowPendingMfa: true }), async (req, res) => {
  const me = requireUser(req);
  const user = await prisma.user.findUniqueOrThrow({
    where: { id: me.id },
    include: { memberships: { include: { organization: true }, orderBy: { createdAt: 'asc' } } },
  });
  res.json({
    user: publicUser(user),
    session: { mfaVerified: req.ctx.session!.mfaVerified, mfaPending: user.mfaEnabled && !req.ctx.session!.mfaVerified },
    organizations: user.memberships.map((m) => ({
      id: m.organization.id,
      name: m.organization.name,
      slug: m.organization.slug,
      plan: m.organization.plan,
      role: m.roleKey,
      permissions: ROLE_DEFINITIONS[m.roleKey as OrgRole]?.permissions ?? [],
    })),
  });
});

// ───────────────────────── MFA (TOTP) ─────────────────────────

authRouter.post('/mfa/setup', requireAuth(), async (req, res) => {
  const me = requireUser(req);
  if (me.mfaEnabled) throw conflict('MFA_ALREADY_ENABLED', 'MFA is already enabled');
  const secret = generateTotpSecret();
  await prisma.user.update({ where: { id: me.id }, data: { mfaPendingSecret: secretBox().encrypt(secret, `mfa:${me.id}`) } });
  res.json({ secret, otpauthUri: totpUri(secret, me.email) });
});

authRouter.post('/mfa/enable', requireAuth(), async (req, res) => {
  const me = requireUser(req);
  const { code } = parse(mfaCodeSchema, req.body);
  const user = await prisma.user.findUniqueOrThrow({ where: { id: me.id } });
  if (user.mfaEnabled) throw conflict('MFA_ALREADY_ENABLED', 'MFA is already enabled');
  if (!user.mfaPendingSecret) throw badRequest('MFA_SETUP_REQUIRED', 'Start MFA setup first');
  const secret = secretBox().decrypt(user.mfaPendingSecret, `mfa:${me.id}`);
  const result = verifyTotp(secret, code);
  if (!result.valid) throw badRequest('MFA_INVALID_CODE', 'The code is not valid. Check your device clock and try again.');
  await prisma.$transaction(async (tx) => {
    await tx.user.update({
      where: { id: me.id },
      data: { mfaEnabled: true, mfaSecretEnc: user.mfaPendingSecret, mfaPendingSecret: null, mfaLastUsedStep: result.step },
    });
    // Sign out every other session: they were not established with MFA.
    await tx.session.updateMany({ where: { userId: me.id, id: { not: req.ctx.session!.id }, revokedAt: null }, data: { revokedAt: new Date() } });
    await tx.session.update({ where: { id: req.ctx.session!.id }, data: { mfaVerified: true } });
    await audit(req, { action: 'auth.mfa.enabled', entityType: 'User', entityId: me.id }, tx);
  });
  res.json({ mfaEnabled: true });
});

authRouter.post('/mfa/verify', authLimiter, requireAuth({ allowPendingMfa: true }), async (req, res) => {
  const me = requireUser(req);
  const { code } = parse(mfaCodeSchema, req.body);
  const user = await prisma.user.findUniqueOrThrow({ where: { id: me.id } });
  if (!user.mfaEnabled || !user.mfaSecretEnc) throw badRequest('MFA_NOT_ENABLED', 'MFA is not enabled');
  if (user.lockedUntil && user.lockedUntil > new Date()) {
    throw new AppError(423, 'ACCOUNT_LOCKED', 'Account temporarily locked after repeated failed attempts. Try again later.');
  }
  const secret = secretBox().decrypt(user.mfaSecretEnc, `mfa:${me.id}`);
  const result = verifyTotp(secret, code, { lastUsedStep: user.mfaLastUsedStep });
  if (!result.valid) {
    await registerFailure(req, user.id, user.failedLoginCount, 'bad_mfa_code');
    throw badRequest('MFA_INVALID_CODE', 'The code is not valid');
  }
  await prisma.user.update({
    where: { id: me.id },
    data: { mfaLastUsedStep: result.step, failedLoginCount: 0, lockedUntil: null, lastLoginAt: new Date() },
  });
  // Rotate the session on privilege elevation (prevents fixation of a pre-MFA token).
  await prisma.session.update({ where: { id: req.ctx.session!.id }, data: { revokedAt: new Date() } });
  await createSession(res, me.id, { mfaVerified: true, userAgent: req.header('user-agent') });
  await audit(req, { action: 'auth.login.success', entityType: 'User', entityId: me.id, metadata: { mfa: true } });
  res.json({ mfaVerified: true });
});

authRouter.post('/mfa/disable', requireAuth(), async (req, res) => {
  const me = requireUser(req);
  const { code, password } = parse(disableMfaSchema, req.body);
  const user = await prisma.user.findUniqueOrThrow({ where: { id: me.id } });
  if (!user.mfaEnabled || !user.mfaSecretEnc) throw badRequest('MFA_NOT_ENABLED', 'MFA is not enabled');
  const secret = secretBox().decrypt(user.mfaSecretEnc, `mfa:${me.id}`);
  const ok = (await verifyPassword(user.passwordHash, password)) && verifyTotp(secret, code, { lastUsedStep: user.mfaLastUsedStep }).valid;
  if (!ok) throw badRequest('MFA_INVALID_CODE', 'Password or code is not valid');
  await prisma.user.update({ where: { id: me.id }, data: { mfaEnabled: false, mfaSecretEnc: null, mfaLastUsedStep: null } });
  await prisma.session.update({ where: { id: req.ctx.session!.id }, data: { mfaVerified: false } });
  await audit(req, { action: 'auth.mfa.disabled', entityType: 'User', entityId: me.id });
  res.json({ mfaEnabled: false });
});

// ───────────────────────── helpers ─────────────────────────

async function registerFailure(req: Request, userId: string, currentCount: number, reason: string) {
  const count = currentCount + 1;
  const lock = count >= MAX_FAILED_ATTEMPTS;
  await prisma.user.update({
    where: { id: userId },
    data: { failedLoginCount: lock ? 0 : count, lockedUntil: lock ? new Date(Date.now() + LOCKOUT_MS) : undefined },
  });
  await audit(req, {
    action: lock ? 'auth.account.locked' : 'auth.login.failed',
    entityType: 'User',
    entityId: userId,
    actorId: userId,
    metadata: { reason },
  });
}

function publicUser(u: { id: string; email: string; name: string; mfaEnabled: boolean; platformRole: string; timezone: string; locale: string }) {
  return { id: u.id, email: u.email, name: u.name, mfaEnabled: u.mfaEnabled, platformRole: u.platformRole, timezone: u.timezone, locale: u.locale };
}

