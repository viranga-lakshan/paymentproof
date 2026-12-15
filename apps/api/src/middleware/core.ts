import { randomUUID } from 'node:crypto';
import { hmacSha256Hex, randomToken, safeEqual } from '@paymentproof/security-utils';
import type { NextFunction, Request, Response } from 'express';
import { config } from '../config/env';
import { AppError, forbidden } from '../lib/errors';
import { hashIp } from '../lib/security';
import { csrfCookieName, csrfCookieOptions } from '../lib/session';

/** Attach request ID (echoed in X-Request-Id) and hashed client IP. */
export function requestContext(req: Request, res: Response, next: NextFunction) {
  const incoming = req.header('x-request-id');
  const requestId = incoming && /^[A-Za-z0-9-]{8,64}$/.test(incoming) ? incoming : randomUUID();
  req.ctx = { requestId, ipHash: hashIp(req.ip) };
  res.setHeader('x-request-id', requestId);
  next();
}

// ───────────────────────── CSRF ─────────────────────────
// Signed double-submit token + Origin check. SameSite=Lax session cookies are the
// first line of defence; this blocks the remaining same-site / legacy-browser cases.

const csrfKey = () => Buffer.from(config().SESSION_SECRET, 'base64');

export function issueCsrfToken(): string {
  const nonce = randomToken(18);
  return `${nonce}.${hmacSha256Hex(csrfKey(), `csrf:${nonce}`)}`;
}

function csrfTokenValid(token: string): boolean {
  const [nonce, sig] = token.split('.');
  if (!nonce || !sig) return false;
  return safeEqual(sig, hmacSha256Hex(csrfKey(), `csrf:${nonce}`));
}

export function ensureCsrfCookie(req: Request, res: Response): string {
  const existing = req.cookies?.[csrfCookieName()] as string | undefined;
  if (existing && csrfTokenValid(existing)) return existing;
  const token = issueCsrfToken();
  res.cookie(csrfCookieName(), token, csrfCookieOptions());
  return token;
}

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export function csrfProtection(req: Request, _res: Response, next: NextFunction) {
  if (SAFE_METHODS.has(req.method)) return next();
  const origin = req.header('origin');
  if (origin && origin !== config().APP_ORIGIN) {
    return next(forbidden('Cross-origin request rejected', 'CSRF_ORIGIN_MISMATCH'));
  }
  const cookie = req.cookies?.[csrfCookieName()] as string | undefined;
  const header = req.header('x-csrf-token');
  if (!cookie || !header || !safeEqual(cookie, header) || !csrfTokenValid(header)) {
    return next(forbidden('Missing or invalid CSRF token', 'CSRF_INVALID'));
  }
  next();
}

// ───────────────────────── Errors ─────────────────────────

export function notFoundHandler(req: Request, _res: Response, next: NextFunction) {
  next(new AppError(404, 'ROUTE_NOT_FOUND', `No route for ${req.method} ${req.path}`));
}
