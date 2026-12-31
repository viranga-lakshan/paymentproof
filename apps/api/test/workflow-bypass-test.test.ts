import { describe, expect, it } from 'vitest';
import { runWorkflowBypassTest } from '../src/modules/deep-scan-requests/workflow-bypass-test';
import { startLabSite } from './helpers';

describe('workflow step-order bypass test', () => {
  it('returns NOT_TESTED when activeTamperingAuthorized is false', async () => {
    const result = await runWorkflowBypassTest({
      baseUrl: 'https://example.invalid',
      approvedScope: ['example.invalid'],
      workflowLaterStepPath: '/checkout/review',
      activeTamperingAuthorized: false,
    });
    expect(result.requestsSent).toBe(0);
    expect(result.findings).toHaveLength(0);
  });

  it('returns NOT_TESTED when no step path is configured', async () => {
    const result = await runWorkflowBypassTest({
      baseUrl: 'https://example.invalid',
      approvedScope: ['example.invalid'],
      activeTamperingAuthorized: true,
    });
    expect(result.findings.some((f) => f.code === 'WORKFLOW_STEP_NOT_CONFIGURED')).toBe(true);
  });

  it('CONFIRMS a later step accepted out of order (2xx success)', async () => {
    const site = await startLabSite(async (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (u.pathname === '/checkout/review' && req.method === 'POST') {
        // Vulnerable: no prerequisite state check.
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ success: true, nextStep: 'confirm' }));
        return;
      }
      res.writeHead(404).end();
    });
    try {
      const result = await runWorkflowBypassTest({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        workflowLaterStepPath: '/checkout/review',
        activeTamperingAuthorized: true,
      });
      expect(result.findings.find((f) => f.code === 'WORKFLOW_STEP_ORDER_NOT_ENFORCED')?.classification).toBe('CONFIRMED');
      expect(result.requestsSent).toBe(1);
    } finally {
      await site.close();
    }
  });

  it('does NOT flag a server that rejects the out-of-order step (4xx)', async () => {
    const site = await startLabSite(async (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (u.pathname === '/checkout/review' && req.method === 'POST') {
        res.writeHead(409, { 'content-type': 'application/json' }).end(JSON.stringify({ success: false, error: 'complete prior step first' }));
        return;
      }
      res.writeHead(404).end();
    });
    try {
      const result = await runWorkflowBypassTest({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        workflowLaterStepPath: '/checkout/review',
        activeTamperingAuthorized: true,
      });
      expect(result.findings.some((f) => f.code === 'WORKFLOW_STEP_ORDER_NOT_ENFORCED')).toBe(false);
      expect(result.findings.some((f) => f.code === 'WORKFLOW_STEP_ORDER_POTENTIAL')).toBe(false);
    } finally {
      await site.close();
    }
  });

  it('is BLOCKED by the guard against a money-movement path', async () => {
    const result = await runWorkflowBypassTest({
      baseUrl: 'https://example.invalid',
      approvedScope: ['example.invalid'],
      workflowLaterStepPath: '/payment/charge',
      activeTamperingAuthorized: true,
    });
    expect(result.findings.some((f) => f.classification === 'CONFIRMED')).toBe(false);
    expect(JSON.stringify(result.tested)).toMatch(/ProductionSafetyGuard blocked/);
  });
});
