import { prisma } from '@paymentproof/database';
import { z } from 'zod';
import { audit } from '../../lib/audit';
import { tenant } from '../../lib/context';
import { isLabHostAllowed } from '../../lib/network';
import { notFound, unprocessable } from '../../lib/errors';
import { parse } from '../../lib/validate';
import { requireAuth, requireMfa, requireOrg, requirePermission } from '../../middleware/auth';
import { Router } from 'express';
import { ensureLabMerchant, resetLabMerchant, setInsecureMode } from './service';

/**
 * Admin surface for the mock merchant lab PP-001…012 run against (see
 * service.ts). Only meaningful for a LOCAL_LAB Target with ALLOW_LOCAL_LAB
 * enabled — never usable against a real production/staging target.
 */
export const labMerchantRouter = Router({ mergeParams: true });
labMerchantRouter.use(requireAuth(), requireOrg);

async function loadLabTarget(organizationId: string, targetId: string) {
  const target = await prisma.target.findFirst({ where: { id: targetId, organizationId } });
  if (!target) throw notFound('Target');
  if (target.environment !== 'LOCAL_LAB' || !isLabHostAllowed(target.domain)) {
    throw unprocessable('NOT_A_LAB_TARGET', 'The mock merchant lab is only available for a LOCAL_LAB target on the local-lab allow-list');
  }
  return target;
}

function serialize(m: { id: string; targetId: string; insecureMode: boolean; createdAt: Date }) {
  return { id: m.id, targetId: m.targetId, insecureMode: m.insecureMode, createdAt: m.createdAt };
}

labMerchantRouter.get('/', requirePermission('labmerchant.view'), async (req, res) => {
  const { org } = tenant(req);
  const target = await loadLabTarget(org.id, (req.params as Record<string, string>).id!);
  const merchant = await ensureLabMerchant(org.id, target.id);
  res.json({ labMerchant: serialize(merchant) });
});

labMerchantRouter.post('/reset', requirePermission('labmerchant.manage'), requireMfa, async (req, res) => {
  const { org } = tenant(req);
  const target = await loadLabTarget(org.id, (req.params as Record<string, string>).id!);
  const merchant = await ensureLabMerchant(org.id, target.id);
  await resetLabMerchant(merchant.id);
  await audit(req, { action: 'labmerchant.reset', entityType: 'LabMerchant', entityId: merchant.id, metadata: { targetId: target.id } });
  res.json({ labMerchant: serialize(merchant) });
});

// PP-011 expects this change to require MFA, a dedicated permission, and an audit record — all three are enforced here.
const configSchema = z.object({ insecureMode: z.boolean() });

labMerchantRouter.patch('/', requirePermission('labmerchant.manage'), requireMfa, async (req, res) => {
  const { org } = tenant(req);
  const target = await loadLabTarget(org.id, (req.params as Record<string, string>).id!);
  const input = parse(configSchema, req.body);
  const merchant = await ensureLabMerchant(org.id, target.id);
  await setInsecureMode(merchant.id, input.insecureMode);
  await audit(req, { action: 'labmerchant.config_changed', entityType: 'LabMerchant', entityId: merchant.id, metadata: { insecureMode: input.insecureMode } });
  res.json({ labMerchant: serialize({ ...merchant, insecureMode: input.insecureMode }) });
});
