import { prisma } from '@paymentproof/database';
import { sha256Hex } from '@paymentproof/security-utils';
import { Router } from 'express';

export const ssrfCallbackRouter = Router();

/** Public, token-authenticated blind callback sink. It stores metadata only. */
ssrfCallbackRouter.get('/:token', async (req, res) => {
  const token = req.params.token;
  if (!/^[A-Za-z0-9_-]{32,100}$/.test(token)) return res.status(404).end();
  const tokenHash = sha256Hex(token);
  const now = new Date();
  const record = await prisma.ssrfCallbackToken.findFirst({
    where: { tokenHash, expiresAt: { gt: now } },
    select: { id: true, firstSeenAt: true },
  });
  if (!record) return res.status(404).end();
  await prisma.ssrfCallbackToken.update({
    where: { id: record.id },
    data: {
      hitCount: { increment: 1 },
      firstSeenAt: record.firstSeenAt ?? now,
      lastSeenAt: now,
      lastMethod: 'GET',
      lastUserAgent: String(req.header('user-agent') ?? '').slice(0, 300) || null,
    },
  });
  res.status(204).end();
});
