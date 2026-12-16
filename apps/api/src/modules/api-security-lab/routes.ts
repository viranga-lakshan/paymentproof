import { Router } from 'express';
import { z } from 'zod';
import { audit } from '../../lib/audit';
import { tenant } from '../../lib/context';
import { parse } from '../../lib/validate';
import { requireAuth, requireOrg, requirePermission } from '../../middleware/auth';
import { runApiAuthorizationLab, type ApiLabMode } from './engine';

export const apiSecurityLabRouter = Router();
apiSecurityLabRouter.use(requireAuth(), requireOrg, requirePermission('labmerchant.view'));

apiSecurityLabRouter.get('/', (_req, res) => {
  res.json({
    lab: {
      name: 'Synthetic API Authorization Lab',
      modes: ['VULNERABLE_DEMO', 'SECURE'],
      scenarios: ['authentication', 'cross-tenant IDOR read', 'cross-tenant update', 'role escalation', 'object ownership', 'authorized access'],
      syntheticOnly: true,
      limitation: 'These deterministic scenarios demonstrate authorization policy patterns. They do not call or assess a customer API.',
    },
  });
});

apiSecurityLabRouter.post('/run', async (req, res) => {
  const { org } = tenant(req);
  const input = parse(z.object({ mode: z.enum(['VULNERABLE_DEMO', 'SECURE']).default('SECURE') }), req.body ?? {});
  const results = runApiAuthorizationLab(input.mode as ApiLabMode);
  await audit(req, {
    action: 'api_security_lab.completed',
    entityType: 'ApiSecurityLab',
    metadata: {
      mode: input.mode,
      total: results.length,
      passed: results.filter((r) => r.status === 'PASSED').length,
      failed: results.filter((r) => r.status === 'FAILED').length,
      syntheticOnly: true,
    },
    organizationId: org.id,
  });
  res.json({
    run: {
      mode: input.mode,
      syntheticOnly: true,
      completedAt: new Date().toISOString(),
      summary: {
        total: results.length,
        passed: results.filter((r) => r.status === 'PASSED').length,
        failed: results.filter((r) => r.status === 'FAILED').length,
      },
      results,
    },
  });
});
