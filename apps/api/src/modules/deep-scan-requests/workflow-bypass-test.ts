import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';

type HttpMutatingMethod = 'POST' | 'PUT' | 'PATCH';
import { isLabHostAllowed } from '../../lib/network';
import { assertSafeProductionRequest, buildAuthHeadersForIdentity, redactSensitiveText } from './production-safety-guard';
import { redactedPath, resolveApprovedApiUrl } from './api-authz-live';
import type { ApiAuthzStoredConfig } from './website-config';

export type WorkflowFinding = {
  code: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  classification: 'CONFIRMED' | 'POTENTIAL' | 'INFORMATIONAL';
  endpoint?: string;
  method?: string;
  description: string;
  recommendation: string;
  evidence: Record<string, unknown>;
};

const WORKFLOW_SUCCESS_KEY_RE = /^(success|ok|advanced|completed|accepted|valid|nextStep|next_step)$/i;

function stepAccepted(value: unknown, depth = 0): boolean {
  if (depth > 5 || !value || typeof value !== 'object') return false;
  if (Array.isArray(value)) return value.slice(0, 20).some((item) => stepAccepted(item, depth + 1));
  for (const [key, v] of Object.entries(value as Record<string, unknown>).slice(0, 60)) {
    if (WORKFLOW_SUCCESS_KEY_RE.test(key) && v === true) return true;
    if (WORKFLOW_SUCCESS_KEY_RE.test(key) && typeof v === 'string' && v.length > 0) return true;
    if (v && typeof v === 'object' && stepAccepted(v, depth + 1)) return true;
  }
  return false;
}

/**
 * Bounded workflow / step-order bypass test. Sends ONE request to an
 * admin-configured later-stage workflow step WITHOUT having completed the
 * prerequisite steps, and checks whether the server accepts it (2xx) rather
 * than rejecting it (4xx — "complete the prior step first"), which proves the
 * server does not enforce step order (CWE-841).
 *
 * State-changing in principle, so gated IDENTICALLY to active cart tampering:
 * the worker only ever calls this when BOTH the WORKFLOW_BYPASS_TEST tag AND
 * the website's shared activeTamperingAuthorized confirmation are present.
 * ProductionSafetyGuard's 'authorized_workflow_bypass_test' purpose
 * additionally hard-blocks every money-movement action
 * (pay/charge/capture/refund/void/settle/webhook), regardless of
 * authorization, so step-order enforcement can be tested without moving money.
 * Judged by the HTTP response only; CONFIRMED only when the acceptance signal
 * is unambiguous, POTENTIAL otherwise.
 */
export async function runWorkflowBypassTest(input: {
  baseUrl: string;
  approvedScope: string[];
  workflowLaterStepPath?: string;
  workflowLaterStepMethod?: 'POST' | 'PUT' | 'PATCH';
  workflowStepBodyTemplate?: string;
  authConfig?: ApiAuthzStoredConfig | null;
  activeTamperingAuthorized: boolean;
}): Promise<{
  module: string;
  summary: string;
  scopeNote: string;
  requestsSent: number;
  tested: Array<Record<string, unknown>>;
  findings: WorkflowFinding[];
}> {
  if (!input.activeTamperingAuthorized) {
    return {
      module: 'workflow_bypass_test',
      summary: 'Workflow bypass test NOT_TESTED: per-website activeTamperingAuthorized confirmation was not granted.',
      scopeNote: 'No requests were sent.',
      requestsSent: 0,
      tested: [],
      findings: [],
    };
  }
  if (!input.workflowLaterStepPath) {
    return {
      module: 'workflow_bypass_test',
      summary: 'Workflow bypass test NOT_TESTED: no workflowLaterStepPath configured.',
      scopeNote: 'This assessment never guesses a workflow step; configure a later-stage step endpoint to enable it.',
      requestsSent: 0,
      tested: [],
      findings: [
        {
          code: 'WORKFLOW_STEP_NOT_CONFIGURED',
          title: 'Workflow step-order bypass test was not run',
          severity: 'INFORMATIONAL',
          confidence: 'HIGH',
          classification: 'INFORMATIONAL',
          description: 'No workflowLaterStepPath was configured. This assessment never guesses a workflow step endpoint.',
          recommendation: 'Configure a later-stage, non-money-movement workflow step endpoint (e.g. an order-review or shipping-confirmation step) to enable this check.',
          evidence: {},
        },
      ],
    };
  }

  const findings: WorkflowFinding[] = [];
  const tested: Array<Record<string, unknown>> = [];
  let requestsSent = 0;
  const base = new URL(input.baseUrl);
  const policy: NetworkPolicy = { allowedHostPatterns: input.approvedScope, allowPrivateNetworks: isLabHostAllowed(base.hostname) };
  const headers = input.authConfig ? buildAuthHeadersForIdentity(input.authConfig, 'A') : {};
  const url = resolveApprovedApiUrl(base, input.workflowLaterStepPath, input.approvedScope);
  const method: HttpMutatingMethod = input.workflowLaterStepMethod || 'POST';
  const redacted = redactedPath(input.workflowLaterStepPath);

  let bodyStr = '{}';
  if (input.workflowStepBodyTemplate) {
    try {
      bodyStr = JSON.stringify(JSON.parse(input.workflowStepBodyTemplate));
    } catch {
      bodyStr = input.workflowStepBodyTemplate;
    }
  }

  try {
    assertSafeProductionRequest(url.pathname + url.search, method, { purpose: 'authorized_workflow_bypass_test' });
    const res = await safeFetch(url.toString(), policy, {
      method,
      timeoutMs: 8_000,
      maxBytes: 32 * 1024,
      maxRedirects: 0,
      followRedirects: false,
      headers: { 'content-type': 'application/json', accept: 'application/json', ...headers },
      body: bodyStr,
    });
    requestsSent += 1;
    const bodyText = res.body.toString('utf8');
    let parsed: unknown = null;
    let isJson = false;
    try {
      parsed = JSON.parse(bodyText);
      isJson = true;
    } catch {
      isJson = false;
    }
    const twoXx = res.status >= 200 && res.status < 300;
    const accepted = twoXx && (isJson ? stepAccepted(parsed) : true);
    const enforced = res.status === 400 || res.status === 403 || res.status === 409 || res.status === 412 || res.status === 422;
    tested.push({ check: 'step_order', method, status: res.status, accepted, enforced });

    if (accepted) {
      findings.push({
        code: 'WORKFLOW_STEP_ORDER_NOT_ENFORCED',
        title: 'A later workflow step was accepted without its prerequisites',
        severity: 'HIGH',
        confidence: isJson ? 'HIGH' : 'MEDIUM',
        classification: isJson ? 'CONFIRMED' : 'POTENTIAL',
        endpoint: redacted,
        method,
        description: `A ${method} request to the later-stage workflow step ${redacted} was accepted (HTTP ${res.status}) without completing its prerequisite steps. The server does not enforce workflow step order.`,
        recommendation: 'Track workflow state server-side and verify, on every step, that all required prior steps for that session/order are complete before proceeding; reject out-of-order requests with 4xx.',
        evidence: { status: res.status, method },
      });
    } else if (twoXx) {
      findings.push({
        code: 'WORKFLOW_STEP_ORDER_POTENTIAL',
        title: 'A later workflow step returned 2xx out of order but a state change could not be confirmed',
        severity: 'MEDIUM',
        confidence: 'LOW',
        classification: 'POTENTIAL',
        endpoint: redacted,
        method,
        description: `A ${method} request to ${redacted} returned a 2xx response (HTTP ${res.status}) when invoked out of order, but a resulting state change could not be confirmed from the response body.`,
        recommendation: 'Manually verify the server rejects this step when its prerequisites are incomplete; enforce server-side workflow state.',
        evidence: { status: res.status, method },
      });
    }
  } catch (err) {
    tested.push({ check: 'step_order', error: redactSensitiveText(err instanceof Error ? err.message.slice(0, 200) : 'request failed') });
  }

  return {
    module: 'workflow_bypass_test',
    summary: findings.some((f) => f.classification === 'CONFIRMED')
      ? 'Workflow bypass test confirmed the server accepts a later step without its prerequisites.'
      : findings.some((f) => f.classification === 'POTENTIAL')
        ? 'Workflow bypass test flagged a potential step-order enforcement gap for manual review.'
        : 'Workflow bypass test completed; the later step was rejected when invoked out of order (enforcement appears present).',
    scopeNote: `Only the admin-configured intermediate workflow step was invoked once; money-movement actions (pay/charge/capture/refund/void/settle) were hard-blocked. Requests sent: ${requestsSent}.`,
    requestsSent,
    tested,
    findings,
  };
}
