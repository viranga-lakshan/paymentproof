import { prisma } from '@paymentproof/database';
import { z } from '@paymentproof/validation';
import { Router } from 'express';
import { audit } from '../../lib/audit';
import { requireUser } from '../../lib/context';
import { parse } from '../../lib/validate';
import { requireAuth } from '../../middleware/auth';

export const usersRouter = Router();
usersRouter.use(requireAuth());

const SUPPORTED_TIMEZONES = new Set(Intl.supportedValuesOf('timeZone').concat('UTC'));

const updateMeSchema = z.object({
  name: z.string().trim().min(1).max(100).optional(),
  timezone: z.string().refine((tz) => SUPPORTED_TIMEZONES.has(tz), 'Unknown IANA time zone').optional(),
  locale: z.enum(['en']).optional(), // English initially; catalogue is extensible
});

usersRouter.patch('/me', async (req, res) => {
  const me = requireUser(req);
  const input = parse(updateMeSchema, req.body);
  const user = await prisma.user.update({ where: { id: me.id }, data: input });
  await audit(req, { action: 'user.profile_updated', entityType: 'User', entityId: me.id, metadata: { fields: Object.keys(input) } });
  res.json({ user: { id: user.id, name: user.name, email: user.email, timezone: user.timezone, locale: user.locale } });
});
