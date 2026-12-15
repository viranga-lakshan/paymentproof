import { prisma } from '@paymentproof/database';
import { randomToken, sha256Hex } from '@paymentproof/security-utils';
import type { CookieOptions, Response } from 'express';
import { config } from '../config/env';

const isProd = () => config().NODE_ENV === 'production';

/** `__Host-` prefix pins the cookie to this exact origin over HTTPS (production only). */
export const sessionCookieName = () => (isProd() ? '__Host-pp_session' : 'pp_session');
export const csrfCookieName = () => (isProd() ? '__Host-pp_csrf' : 'pp_csrf');

const baseCookie = (): CookieOptions => ({ path: '/', secure: isProd(), sameSite: 'lax' });

export async function createSession(res: Response, userId: string, opts: { mfaVerified: boolean; userAgent?: string }) {
  const token = randomToken(32);
  const ttlMs = config().SESSION_TTL_HOURS * 3600_000;
  const session = await prisma.session.create({
    data: {
      tokenHash: sha256Hex(token),
      userId,
      mfaVerified: opts.mfaVerified,
      userAgent: opts.userAgent?.slice(0, 256),
      expiresAt: new Date(Date.now() + ttlMs),
    },
  });
  res.cookie(sessionCookieName(), token, { ...baseCookie(), httpOnly: true, maxAge: ttlMs });
  return session;
}

export function clearSessionCookie(res: Response) {
  res.clearCookie(sessionCookieName(), { ...baseCookie(), httpOnly: true });
}

export async function findActiveSession(token: string) {
  const session = await prisma.session.findUnique({
    where: { tokenHash: sha256Hex(token) },
    include: { user: true },
  });
  if (!session || session.revokedAt || session.expiresAt <= new Date()) return null;
  const idleMs = config().SESSION_IDLE_MINUTES * 60_000;
  if (Date.now() - session.lastSeenAt.getTime() > idleMs) return null;
  // Sliding idle window, written at most once a minute.
  if (Date.now() - session.lastSeenAt.getTime() > 60_000) {
    await prisma.session.update({ where: { id: session.id }, data: { lastSeenAt: new Date() } });
  }
  return session;
}

export function csrfCookieOptions(): CookieOptions {
  // Readable by the dashboard's JS so it can echo it in the X-CSRF-Token header.
  return { ...baseCookie(), httpOnly: false, maxAge: 7 * 24 * 3600_000 };
}
