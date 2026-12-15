import { prisma } from '@paymentproof/database';
import type { Permission } from '@paymentproof/shared-types';
import type { NextFunction, Request, Response } from 'express';
import { config } from '../config/env';
import { forbidden, notFound, unauthorized } from '../lib/errors';
import { isOrgRole, permissionsForRole } from '../lib/rbac';
import { findActiveSession, sessionCookieName } from '../lib/session';

/** Loads the session (if any) into req.ctx. Never rejects on its own. */
export async function loadSession(req: Request, _res: Response, next: NextFunction) {
  const token = req.cookies?.[sessionCookieName()] as string | undefined;
  if (token && token.length <= 128) {
    const session = await findActiveSession(token);
    if (session) {
      const u = session.user;
      req.ctx.user = { id: u.id, email: u.email, name: u.name, platformRole: u.platformRole, mfaEnabled: u.mfaEnabled };
      req.ctx.session = { id: session.id, mfaVerified: session.mfaVerified };
    }
  }
  next();
}

/**
 * Requires a fully authenticated session. Sessions awaiting their MFA step are
 * only accepted where `allowPendingMfa` is set (MFA verify, logout, /me).
 */
export function requireAuth(opts: { allowPendingMfa?: boolean } = {}) {
  return (req: Request, _res: Response, next: NextFunction) => {
    const { user, session } = req.ctx;
    if (!user || !session) return next(unauthorized());
    if (user.mfaEnabled && !session.mfaVerified && !opts.allowPendingMfa) {
      return next(forbidden('Multi-factor verification required', 'MFA_PENDING'));
    }
    next();
  };
}

/**
 * Resolves the active organization from the X-Organization-Id header (or an
 * :orgId route param) and verifies membership. Non-members get 404, never 403,
 * so organization IDs cannot be probed.
 */
export async function requireOrg(req: Request, _res: Response, next: NextFunction) {
  const user = req.ctx.user;
  if (!user) return next(unauthorized());
  const orgId = (req.params as Record<string, string | undefined>).orgId ?? req.header('x-organization-id');
  if (!orgId || !/^[0-9a-f-]{36}$/i.test(orgId)) {
    return next(forbidden('Select an organization (X-Organization-Id header)', 'ORG_REQUIRED'));
  }
  const membership = await prisma.organizationMember.findUnique({
    where: { organizationId_userId: { organizationId: orgId, userId: user.id } },
  });
  if (!membership || !isOrgRole(membership.roleKey)) return next(notFound('Organization'));
  req.ctx.org = { id: orgId, role: membership.roleKey, permissions: await permissionsForRole(membership.roleKey) };
  next();
}

export function requirePermission(...perms: Permission[]) {
  return (req: Request, _res: Response, next: NextFunction) => {
    const org = req.ctx.org;
    if (!org) return next(forbidden('Organization context required', 'ORG_REQUIRED'));
    const missing = perms.filter((p) => !org.permissions.has(p));
    if (missing.length) return next(forbidden(`Missing permission: ${missing.join(', ')}`));
    next();
  };
}

/** Privileged actions require an MFA-enrolled account and an MFA-verified session. */
export function requireMfa(req: Request, _res: Response, next: NextFunction) {
  if (!config().REQUIRE_MFA_FOR_PRIVILEGED) return next();
  const { user, session } = req.ctx;
  if (!user || !session) return next(unauthorized());
  if (!user.mfaEnabled || !session.mfaVerified) {
    return next(forbidden('Enable multi-factor authentication to perform this privileged action', 'MFA_REQUIRED'));
  }
  next();
}
