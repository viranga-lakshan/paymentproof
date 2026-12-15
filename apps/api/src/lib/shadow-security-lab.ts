import type { ScanModule } from './scan-modules';
import type { WebsiteCrawlReport } from './website-crawler';

type SimulationStatus = 'SIMULATED' | 'REVIEW_REQUIRED' | 'NO_PUBLIC_SIGNAL';

interface SandboxScenario {
  id: string;
  category: 'SQL_INJECTION' | 'XSS' | 'AUTHORIZATION' | 'PAYMENT_INTEGRITY' | 'WEBHOOK' | 'INPUT_VALIDATION';
  title: string;
  status: SimulationStatus;
  targetEvidence: string[];
  simulatedCheck: string;
  result: string;
  limitation: string;
}

const MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/**
 * Builds an isolated, deterministic threat-model simulation from public crawl
 * metadata. It never sends test strings/payloads to the target, invokes APIs,
 * creates a database, authenticates, or changes remote state. Results describe
 * what a separate synthetic lab scenario would exercise, not target findings.
 */
export function shadowSecurityLabModule(report: WebsiteCrawlReport): ScanModule {
  const apis = report.apiDiscovery;
  const pages = report.pages;
  const evidenceFor = (pattern: RegExp): string[] => apis
    .filter((api) => pattern.test([api.endpoint, api.category, ...api.requestFields, ...api.responseFields].join(' ')))
    .slice(0, 10)
    .map((api) => `${api.methods.join('/')} ${api.endpoint}`);

  const sqlEvidence = evidenceFor(/search|filter|query|product|catalog|login|account/i);
  const inputEvidence = pages
    .filter((page) => page.clientValidationIndicators.length > 0)
    .slice(0, 10)
    .map((page) => page.url);
  const authEvidence = evidenceFor(/account|user|profile|order|admin|auth|customer/i);
  const paymentEvidence = evidenceFor(/payment|checkout|cart|price|amount|order|refund/i);
  const webhookEvidence = evidenceFor(/webhook|callback|notification|payment/i);
  const mutationEvidence = apis
    .filter((api) => api.methods.some((method) => MUTATION_METHODS.has(method.toUpperCase())))
    .slice(0, 10)
    .map((api) => `${api.methods.join('/')} ${api.endpoint}`);

  const scenarios: SandboxScenario[] = [
    {
      id: 'SHADOW-SQLI-01',
      category: 'SQL_INJECTION',
      title: 'SQL injection resilience (synthetic database)',
      status: sqlEvidence.length ? 'REVIEW_REQUIRED' : 'SIMULATED',
      targetEvidence: sqlEvidence,
      simulatedCheck: 'Run benign input-handling cases against a disposable in-memory fixture using both unsafe-string and parameterized-query examples; compare expected fixture behavior.',
      result: 'Simulation recipe prepared; no SQL was sent to the submitted website and no remote database was accessed.',
      limitation: 'Cannot determine whether the target uses SQL, which query builder it uses, or whether its server-side queries are injectable.',
    },
    {
      id: 'SHADOW-XSS-01',
      category: 'XSS',
      title: 'Cross-site scripting output-encoding resilience (synthetic page)',
      status: inputEvidence.length ? 'REVIEW_REQUIRED' : 'SIMULATED',
      targetEvidence: inputEvidence,
      simulatedCheck: 'Exercise synthetic reflected/stored/DOM rendering fixtures and verify text-context escaping, attribute encoding, and safe DOM sinks.',
      result: 'Local rendering test plan prepared; no script or HTML test input was submitted to the target.',
      limitation: 'Public frontend references do not prove a reachable exploitable XSS path in the deployed application.',
    },
    {
      id: 'SHADOW-AUTHZ-01',
      category: 'AUTHORIZATION',
      title: 'Object-level authorization and IDOR resilience (synthetic users)',
      status: authEvidence.length || mutationEvidence.length ? 'REVIEW_REQUIRED' : 'SIMULATED',
      targetEvidence: [...authEvidence, ...mutationEvidence].slice(0, 12),
      simulatedCheck: 'Use two synthetic users and synthetic object IDs in a local fixture; verify owner, tenant, role, and deny-by-default checks for read and mutation operations.',
      result: 'Synthetic authorization matrix prepared; no target accounts, identifiers, cookies, or tokens were accessed.',
      limitation: 'Cannot confirm the target API authorization behavior without an explicitly authorized staging integration.',
    },
    {
      id: 'SHADOW-PAY-01',
      category: 'PAYMENT_INTEGRITY',
      title: 'Payment amount and order-state integrity (mock merchant)',
      status: paymentEvidence.length ? 'REVIEW_REQUIRED' : 'SIMULATED',
      targetEvidence: paymentEvidence,
      simulatedCheck: 'Use synthetic products, prices, orders, and provider events to verify server-calculated totals, verified payment transitions, idempotency, and paid-before-fulfilment rules.',
      result: 'Mock merchant scenario prepared; no real payment, refund, order, inventory, or fulfilment action occurred.',
      limitation: 'Does not verify the target merchant backend or payment-provider configuration.',
    },
    {
      id: 'SHADOW-WEBHOOK-01',
      category: 'WEBHOOK',
      title: 'Webhook signature, replay, and idempotency resilience (mock receiver)',
      status: webhookEvidence.length ? 'REVIEW_REQUIRED' : 'SIMULATED',
      targetEvidence: webhookEvidence,
      simulatedCheck: 'Use a local mock receiver and synthetic event fixtures to check invalid signatures, stale timestamps, duplicate event IDs, and idempotent processing.',
      result: 'Mock receiver scenario prepared; no webhook was sent to the target.',
      limitation: 'A public URL rarely exposes webhook receiver configuration; target behavior remains unverified.',
    },
    {
      id: 'SHADOW-INPUT-01',
      category: 'INPUT_VALIDATION',
      title: 'Input validation and boundary handling (synthetic API)',
      status: mutationEvidence.length || inputEvidence.length ? 'REVIEW_REQUIRED' : 'SIMULATED',
      targetEvidence: [...mutationEvidence, ...inputEvidence].slice(0, 12),
      simulatedCheck: 'Exercise local fixtures with empty, oversized, malformed, unexpected-type, and boundary-value inputs; assert safe validation errors.',
      result: 'Local validation test plan prepared; no requests were sent to discovered target endpoints.',
      limitation: 'Client-side validation evidence cannot establish server-side validation quality.',
    },
  ];

  return {
    module: 'shadow_security_lab',
    summary: `Prepared ${scenarios.length} isolated security simulation scenarios; ${scenarios.filter((scenario) => scenario.status === 'REVIEW_REQUIRED').length} linked to public review indicators`,
    findings: [],
    data: {
      mode: 'SIMULATION_ONLY',
      targetContactedForActiveTesting: false,
      remoteDatabaseAccessed: false,
      remoteStateChanged: false,
      scenarios,
      safetyBoundary: 'All scenario execution is synthetic and local to the PaymentProof lab. No payloads, credentials, API calls, SQL statements, or state-changing requests are sent to the submitted website.',
      interpretation: 'SIMULATED means a local test recipe is available, not that the target passed. REVIEW_REQUIRED means public evidence suggests a useful test area, not that a vulnerability exists. Target verification requires an explicitly authorized staging target.',
    },
  };
}
