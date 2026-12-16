import { prisma } from '@paymentproof/database';
import { createApp } from './app';
import { config } from './config/env';
import { logger } from './lib/logger';
import { startDeepScanWorker } from './modules/deep-scan-requests/worker';

const cfg = config(); // fail fast on invalid configuration
const app = createApp();
const stopDeepScanWorker = startDeepScanWorker();

const server = app.listen(cfg.API_PORT, () => {
  logger.info({ port: cfg.API_PORT, env: cfg.NODE_ENV, labMode: cfg.ALLOW_LOCAL_LAB }, 'PaymentProof API listening');
});
server.requestTimeout = 30_000;
server.headersTimeout = 15_000;

async function shutdown(signal: string) {
  logger.info({ signal }, 'shutting down');
  const forceExit = setTimeout(() => process.exit(1), 10_000);
  forceExit.unref();
  await stopDeepScanWorker();
  server.close(async () => {
    clearTimeout(forceExit);
    await prisma.$disconnect();
    process.exit(0);
  });
}
process.on('SIGINT', () => void shutdown('SIGINT'));
process.on('SIGTERM', () => void shutdown('SIGTERM'));
