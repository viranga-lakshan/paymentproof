import { prisma } from '@paymentproof/database';
import { Router } from 'express';
import { audit } from '../../lib/audit';
import { tenant } from '../../lib/context';
import { AppError, notFound, unprocessable } from '../../lib/errors';
import { requireAuth, requireMfa, requireOrg, requirePermission } from '../../middleware/auth';
import { parse } from '../../lib/validate';
import { z } from 'zod';
import { createLabOrder, ensureLabMerchant, resetLabMerchant, setInsecureMode } from '../lab-merchant/service';
import { createPayHereSandboxCheckout, createStripeSandboxCheckout } from './provider-adapters';
import { PP_TEST_CODES, runPpTest } from '../lab-merchant/pp-tests';

export const paymentLabRouter = Router();
paymentLabRouter.use(requireAuth(), requireOrg);

async function getOrCreateLab(organizationId: string, userId: string) {
  const domain = `paymentproof-lab-${organizationId}.localhost`;
  const target = await prisma.target.upsert({
    where: { organizationId_domain_environment: { organizationId, domain, environment: 'LOCAL_LAB' } },
    update: {},
    create: {
      organizationId,
      createdById: userId,
      url: `http://${domain}`,
      domain,
      displayDomain: domain,
      businessName: 'PaymentProof Synthetic Payment Lab',
      environment: 'LOCAL_LAB',
      status: 'APPROVED_PASSIVE',
      approvedScope: [domain],
      ownerAuthorizerName: 'PaymentProof Lab',
      ownerAuthorizerTitle: 'Synthetic fixture',
      assessmentContactName: 'PaymentProof Lab',
      assessmentContactEmail: 'lab@example.test',
    },
  });
  const merchant = await ensureLabMerchant(organizationId, target.id);
  return { target, merchant };
}

const providerCheckoutSchema = z.object({
  amountCents: z.number().int().min(100).max(100000),
  currency: z.string().trim().regex(/^[A-Za-z]{3}$/).transform((v) => v.toUpperCase()),
});

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

paymentLabRouter.get('/orders/:orderId', requirePermission('labmerchant.view'), async (req, res) => {
  if (!UUID_RE.test(req.params.orderId)) throw notFound('Sandbox payment order');
  const { org, user } = tenant(req);
  const { merchant } = await getOrCreateLab(org.id, user.id);
  const order = await prisma.labOrder.findFirst({
    where: { id: req.params.orderId, merchantId: merchant.id },
    select: { id: true, amountCents: true, currency: true, status: true, createdAt: true, fulfilledAt: true },
  });
  if (!order) throw notFound('Sandbox payment order');
  res.json({ order });
});

paymentLabRouter.post('/providers/stripe/checkout', requirePermission('labmerchant.view'), async (req, res) => {
  const { org, user } = tenant(req);
  const input = parse(providerCheckoutSchema, req.body);
  const { merchant } = await getOrCreateLab(org.id, user.id);
  const order = await createLabOrder(merchant.id, input);
  let checkout: Awaited<ReturnType<typeof createStripeSandboxCheckout>>;
  try {
    checkout = await createStripeSandboxCheckout({ orderId: order.id, amountCents: order.amountCents, currency: order.currency });
  } catch (error) {
    await prisma.labOrder.updateMany({ where: { id: order.id, status: 'FAILED' === order.status ? 'FAILED' : 'PENDING' }, data: { status: 'FAILED' } });
    if (error instanceof AppError) throw error;
    throw unprocessable('PROVIDER_CHECKOUT_UNAVAILABLE', error instanceof Error ? error.message : 'Stripe sandbox checkout creation failed');
  }
  await audit(req, { action: 'payment_lab.stripe_sandbox_checkout_created', entityType: 'LabOrder', entityId: order.id, metadata: { provider: 'STRIPE_SANDBOX', amountCents: order.amountCents, currency: order.currency } });
  res.status(201).json({ order: { id: order.id, status: order.status, amountCents: order.amountCents, currency: order.currency }, checkout });
});

paymentLabRouter.post('/providers/payhere/checkout', requirePermission('labmerchant.view'), async (req, res) => {
  const { org, user } = tenant(req);
  const input = parse(providerCheckoutSchema.extend({ currency: z.enum(['LKR', 'USD']) }), req.body);
  const { merchant } = await getOrCreateLab(org.id, user.id);
  const order = await createLabOrder(merchant.id, input);
  let checkout: ReturnType<typeof createPayHereSandboxCheckout>;
  try {
    checkout = createPayHereSandboxCheckout({ orderId: order.id, amountCents: order.amountCents, currency: order.currency });
  } catch (error) {
    await prisma.labOrder.updateMany({ where: { id: order.id, status: 'PENDING' }, data: { status: 'FAILED' } });
    if (error instanceof AppError) throw error;
    throw unprocessable('PROVIDER_CHECKOUT_UNAVAILABLE', error instanceof Error ? error.message : 'PayHere sandbox checkout creation failed');
  }
  await audit(req, { action: 'payment_lab.payhere_sandbox_checkout_created', entityType: 'LabOrder', entityId: order.id, metadata: { provider: 'PAYHERE_SANDBOX', amountCents: order.amountCents, currency: order.currency } });
  res.status(201).json({ order: { id: order.id, status: order.status, amountCents: order.amountCents, currency: order.currency }, checkout });
});

paymentLabRouter.get('/', requirePermission('labmerchant.view'), async (req, res) => {
  const { org, user } = tenant(req);
  const { target, merchant } = await getOrCreateLab(org.id, user.id);
  const [orders, runs] = await Promise.all([
    prisma.labOrder.count({ where: { merchantId: merchant.id } }),
    prisma.labWebhookEvent.count({ where: { merchantId: merchant.id } }),
  ]);
  res.json({
    lab: {
      id: merchant.id,
      mode: merchant.insecureMode ? 'VULNERABLE_DEMO' : 'SECURE',
      targetName: target.businessName,
      syntheticOnly: true,
      orderCount: orders,
      eventCount: runs,
      testCodes: PP_TEST_CODES,
    },
  });
});

paymentLabRouter.post('/run', requirePermission('labmerchant.view'), async (req, res) => {
  const { org, user } = tenant(req);
  const input = parse(z.object({ resetFixtures: z.boolean().default(true) }), req.body ?? {});
  const { merchant } = await getOrCreateLab(org.id, user.id);
  if (input.resetFixtures) await resetLabMerchant(merchant.id);
  const results = [];
  for (const code of PP_TEST_CODES) {
    results.push(await runPpTest(code, merchant));
  }
  const failed = results.filter((r) => r.status === 'FAILED').length;
  const skipped = results.filter((r) => r.status === 'SKIPPED').length;
  await audit(req, {
    action: 'payment_lab.tests_completed',
    entityType: 'LabMerchant',
    entityId: merchant.id,
    metadata: { mode: merchant.insecureMode ? 'VULNERABLE_DEMO' : 'SECURE', total: results.length, failed, skipped },
  });
  res.json({
    run: {
      mode: merchant.insecureMode ? 'VULNERABLE_DEMO' : 'SECURE',
      syntheticOnly: true,
      completedAt: new Date().toISOString(),
      summary: { total: results.length, passed: results.filter((r) => r.status === 'PASSED').length, failed, skipped },
      results,
    },
  });
});

paymentLabRouter.patch('/mode', requirePermission('labmerchant.manage'), requireMfa, async (req, res) => {
  const { org, user } = tenant(req);
  const input = parse(z.object({ mode: z.enum(['VULNERABLE_DEMO', 'SECURE']) }), req.body);
  const { merchant } = await getOrCreateLab(org.id, user.id);
  await setInsecureMode(merchant.id, input.mode === 'VULNERABLE_DEMO');
  await audit(req, {
    action: 'payment_lab.mode_changed',
    entityType: 'LabMerchant',
    entityId: merchant.id,
    metadata: { mode: input.mode },
  });
  res.json({ mode: input.mode });
});

paymentLabRouter.post('/reset', requirePermission('labmerchant.manage'), requireMfa, async (req, res) => {
  const { org, user } = tenant(req);
  const { merchant } = await getOrCreateLab(org.id, user.id);
  await resetLabMerchant(merchant.id);
  await audit(req, { action: 'payment_lab.reset', entityType: 'LabMerchant', entityId: merchant.id, metadata: { syntheticOnly: true } });
  res.status(204).end();
});
