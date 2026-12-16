import { prisma } from '@paymentproof/database';
import cookieParser from 'cookie-parser';
import express, { type Express } from 'express';
import helmet from 'helmet';
import { config } from './config/env';
import { loadSession } from './middleware/auth';
import { csrfProtection, notFoundHandler, requestContext } from './middleware/core';
import { errorHandler } from './middleware/error-handler';
import { globalLimiter } from './middleware/rate-limit';
import { auditRouter } from './modules/audit/routes';
import { apiSecurityLabRouter } from './modules/api-security-lab/routes';
import { authRouter } from './modules/auth/routes';
import { dashboardRouter } from './modules/dashboard/routes';
import { deepScanRequestsRouter } from './modules/deep-scan-requests/routes';
import { organizationsRouter } from './modules/organizations/routes';
import { paymentLabRouter } from './modules/payment-lab/routes';
import { paymentProviderWebhookRouter } from './modules/payment-lab/provider-webhooks';
import { publicScanRouter } from './modules/public-scan/routes';
import { ssrfCallbackRouter } from './modules/ssrf-callback/routes';
import { usersRouter } from './modules/users/routes';

export function createApp(): Express {
  const cfg = config();
  const app = express();

  app.disable('x-powered-by');
  app.set('trust proxy', cfg.TRUST_PROXY_HOPS);
  app.set('query parser', 'simple');

  app.use(requestContext);
  app.use(
    helmet({
      contentSecurityPolicy: { directives: { defaultSrc: ["'none'"], frameAncestors: ["'none'"] } },
      crossOriginResourcePolicy: { policy: 'same-origin' },
      hsts: cfg.NODE_ENV === 'production' ? { maxAge: 31536000, includeSubDomains: true } : false,
    }),
  );
  app.use((_req, res, next) => {
    res.setHeader('cache-control', 'no-store');
    next();
  });

  // Health endpoints carry no data and need no session.
  app.get('/health/live', (_req, res) => res.json({ status: 'ok' }));
  app.get('/health/ready', async (_req, res) => {
    try {
      await prisma.$queryRaw`SELECT 1`;
      res.json({ status: 'ok', database: 'up' });
    } catch {
      res.status(503).json({ status: 'degraded', database: 'down' });
    }
  });

  app.use('/api', globalLimiter);
  // Provider callbacks verify their own signatures and do not use browser sessions or CSRF tokens.
  app.use('/api/v1/payment-lab/webhooks', paymentProviderWebhookRouter);
  app.use(express.json({ limit: '100kb' }));
  app.use(cookieParser());
  // Blind SSRF callbacks are authenticated by a high-entropy one-time token, not browser cookies.
  app.use('/api/v1/ssrf-callback', ssrfCallbackRouter);
  app.use('/api', csrfProtection);
  app.use('/api', loadSession);

  const v1 = express.Router();
  v1.use('/auth', authRouter);
  v1.use('/users', usersRouter);
  v1.use('/organizations', organizationsRouter);
  v1.use('/public-scans', publicScanRouter);
  v1.use('/payment-lab', paymentLabRouter);
  v1.use('/api-security-lab', apiSecurityLabRouter);
  v1.use('/deep-scan-requests', deepScanRequestsRouter);
  v1.use('/audit-logs', auditRouter);
  v1.use('/dashboard', dashboardRouter);
  app.use('/api/v1', v1);

  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}
