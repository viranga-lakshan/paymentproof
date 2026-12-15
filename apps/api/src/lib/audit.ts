import { prisma, type Prisma } from '@paymentproof/database';
import { redactObject } from '@paymentproof/security-utils';
import type { Request } from 'express';
import { logger } from './logger';

export interface AuditEntry {
  action: string;
  entityType: string;
  entityId?: string;
  organizationId?: string | null;
  actorId?: string | null;
  metadata?: Record<string, unknown>;
}

type Db = Prisma.TransactionClient | typeof prisma;

/**
 * Append-only security audit trail. Metadata is redacted before storage.
 * Pass `db` to write inside an existing transaction.
 */
export async function audit(req: Request | null, entry: AuditEntry, db: Db = prisma): Promise<void> {
  try {
    await db.auditLog.create({
      data: {
        action: entry.action,
        entityType: entry.entityType,
        entityId: entry.entityId,
        organizationId: entry.organizationId ?? req?.ctx.org?.id ?? null,
        actorId: entry.actorId ?? req?.ctx.user?.id ?? null,
        metadata: redactObject(entry.metadata ?? {}) as Prisma.InputJsonValue,
        requestId: req?.ctx.requestId,
        ipHash: req?.ctx.ipHash,
      },
    });
  } catch (err) {
    if (db !== prisma) throw err; // inside a transaction the caller must roll back
    logger.error({ err, action: entry.action }, 'failed to write audit log');
  }
}
