import type { OrgRole, Permission } from '@paymentproof/shared-types';
import type { Request } from 'express';
import { forbidden, unauthorized } from './errors';

export interface AuthUser {
  id: string;
  email: string;
  name: string;
  platformRole: 'SUPER_ADMIN' | 'USER';
  mfaEnabled: boolean;
}

export interface AuthSession {
  id: string;
  mfaVerified: boolean;
}

export interface OrgContext {
  id: string;
  role: OrgRole;
  permissions: ReadonlySet<Permission>;
}

export interface RequestContext {
  requestId: string;
  ipHash?: string;
  user?: AuthUser;
  session?: AuthSession;
  org?: OrgContext;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      ctx: RequestContext;
    }
  }
}

export function requireUser(req: Request): AuthUser {
  if (!req.ctx.user) throw unauthorized();
  return req.ctx.user;
}

/** Returns the authenticated user and their organization context (set by requireOrg). */
export function tenant(req: Request): { user: AuthUser; org: OrgContext } {
  const user = requireUser(req);
  if (!req.ctx.org) throw forbidden('Organization context required');
  return { user, org: req.ctx.org };
}
