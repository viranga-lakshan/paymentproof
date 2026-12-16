import { prisma } from '@paymentproof/database';
import { sha256Hex } from '@paymentproof/security-utils';
import express, { Router, type Express } from 'express';
import { createHmac } from 'node:crypto';
import { isIP } from 'node:net';
import { config } from '../../config/env';

export const ssrfCallbackRouter = Router();

/**
 * Validates that SSRF_CALLBACK_BASE_URL is a safe public HTTPS callback URL
 * (supporting standard domains and *.trycloudflare.com Quick Tunnels, while
 * rejecting HTTP, IP literals, localhost, private/internal hostnames, and
 * embedded credentials or query strings).
 */
export function validateSsrfCallbackBaseUrl(rawUrl: string): URL {
  const callbackUrl = new URL(rawUrl);
  const host = callbackUrl.hostname.toLowerCase();
  if (
    callbackUrl.protocol !== 'https:' ||
    isIP(host) ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    !host.includes('.') ||
    callbackUrl.username ||
    callbackUrl.password ||
    callbackUrl.search ||
    callbackUrl.hash ||
    !callbackUrl.pathname.replace(/\/$/, '').endsWith('/api/v1/ssrf-callback')
  ) {
    throw new Error('SSRF_CALLBACK_BASE_URL must be a public HTTPS URL ending in /api/v1/ssrf-callback');
  }
  return callbackUrl;
}

/**
 * Hashes a raw callback token using HMAC-SHA256 when SSRF_CALLBACK_SECRET is
 * configured, or plain SHA-256 otherwise. Raw tokens are never stored.
 */
export function hashCallbackToken(rawToken: string): string {
  const secret = config().SSRF_CALLBACK_SECRET;
  if (secret) {
    return createHmac('sha256', secret).update(rawToken).digest('hex');
  }
  return sha256Hex(rawToken);
}

async function handleCallback(req: express.Request, res: express.Response) {
  const token = typeof req.params.token === 'string' ? req.params.token : '';
  if (!/^[A-Za-z0-9_-]{32,100}$/.test(token)) return res.status(404).end();
  const tokenHash = hashCallbackToken(token);
  const now = new Date();
  const method = req.method === 'HEAD' ? 'HEAD' : 'GET';
  const userAgent = String(req.header('user-agent') ?? '').slice(0, 300) || null;

  // Atomic single-use claim: only transition hitCount 0 -> 1 while unexpired.
  const claimed = await prisma.ssrfCallbackToken.updateMany({
    where: { tokenHash, hitCount: 0, expiresAt: { gt: now } },
    data: {
      hitCount: 1,
      firstSeenAt: now,
      lastSeenAt: now,
      lastMethod: method,
      lastUserAgent: userAgent,
    },
  });

  if (claimed.count === 1) {
    return res.status(204).end();
  }

  // Distinguish unknown tokens from expired or already-consumed (replayed) tokens.
  const existing = await prisma.ssrfCallbackToken.findUnique({
    where: { tokenHash },
    select: { id: true, hitCount: true, expiresAt: true },
  });
  if (!existing) return res.status(404).end();
  return res.status(410).json({ error: existing.hitCount > 0 ? 'CALLBACK_TOKEN_ALREADY_USED' : 'CALLBACK_TOKEN_EXPIRED' });
}

/** Public, token-authenticated single-use blind callback sink. Stores metadata only. */
ssrfCallbackRouter.get('/:token', (req, res, next) => {
  void handleCallback(req, res).catch(next);
});
ssrfCallbackRouter.head('/:token', (req, res, next) => {
  void handleCallback(req, res).catch(next);
});

/**
 * Isolated Express app for the local SSRF callback receiver port so a
 * Cloudflare Quick Tunnel can expose ONLY /api/v1/ssrf-callback without
 * exposing the main PaymentProof API or dashboard.
 */
export function createSsrfCallbackApp(): Express {
  const app = express();
  app.disable('x-powered-by');
  app.use((_req, res, next) => {
    res.setHeader('cache-control', 'no-store');
    next();
  });
  app.get('/health', (_req, res) => res.json({ status: 'ok', service: 'ssrf-callback-receiver' }));
  app.use('/api/v1/ssrf-callback', ssrfCallbackRouter);
  app.use((_req, res) => res.status(404).end());
  return app;
}
