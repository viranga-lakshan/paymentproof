import { PrismaClient } from '@prisma/client';

export * from '@prisma/client';

const globalForPrisma = globalThis as unknown as { __ppPrisma?: PrismaClient };

/** Single shared client per process (avoids connection exhaustion under hot reload). */
export const prisma: PrismaClient =
  globalForPrisma.__ppPrisma ??
  new PrismaClient({ log: process.env.PRISMA_LOG_QUERIES === 'true' ? ['query', 'warn', 'error'] : ['warn', 'error'] });

if (process.env.NODE_ENV !== 'production') globalForPrisma.__ppPrisma = prisma;
