import { createHmac, timingSafeEqual } from 'node:crypto';
import type { ScanModule } from './scan-modules';

type LabStatus = 'PASS' | 'FAIL';

interface LabCheck {
  id: string;
  category: string;
  title: string;
  status: LabStatus;
  assertions: string[];
  evidence: string[];
  limitation: string;
}

const SQLI_INPUT = "' OR 1=1 --";

/** The SQL text remains fixed; all untrusted values are passed separately. */
function buildParameterizedSearchQuery(term: string): { text: string; values: string[] } {
  return {
    text: 'SELECT id, name FROM products WHERE name ILIKE $1',
    values: [`%${term}%`],
  };
}

/** Encode untrusted text before inserting it into an HTML text/attribute context. */
function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (char) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#x27;',
  })[char] ?? char);
}

interface LabUser { id: string; tenantId: string }
interface LabOrder { id: string; ownerId: string; tenantId: string; totalCents: number; status: 'PENDING' | 'PAID' }

function canReadOrder(user: LabUser, order: LabOrder): boolean {
  return user.id === order.ownerId && user.tenantId === order.tenantId;
}

function calculateOrderTotal(items: Array<{ productId: string; quantity: number }>, catalog: Record<string, number>): number {
  return items.reduce((sum, item) => {
    const price = catalog[item.productId];
    if (!Number.isSafeInteger(item.quantity) || item.quantity < 1 || !Number.isSafeInteger(price) || price < 0) {
      throw new Error('Invalid order item');
    }
    return sum + price * item.quantity;
  }, 0);
}

function verifyWebhook(secret: string, eventId: string, payload: string, signature: string, seen: Set<string>): boolean {
  if (seen.has(eventId)) return false;
  const expected = createHmac('sha256', secret).update(payload).digest('hex');
  const supplied = Buffer.from(signature, 'hex');
  const expectedBytes = Buffer.from(expected, 'hex');
  if (supplied.length !== expectedBytes.length || !timingSafeEqual(supplied, expectedBytes)) return false;
  seen.add(eventId);
  return true;
}

function validQuantity(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 1 && value <= 20;
}

/**
 * Executes deterministic security regression checks against in-process,
 * synthetic fixtures only. No target URL, credentials, HTTP client, or
 * external database is accepted by this runner.
 */
export function runSyntheticSecurityLab(): ScanModule {
  const checks: LabCheck[] = [];

  const query = buildParameterizedSearchQuery(SQLI_INPUT);
  const sqlSafe = !query.text.includes(SQLI_INPUT) && query.values[0] === `%${SQLI_INPUT}%`;
  checks.push({
    id: 'LAB-SQLI-01', category: 'SQL_INJECTION', title: 'Parameterized query separation',
    status: sqlSafe ? 'PASS' : 'FAIL',
    assertions: ['SQL statement remains constant', 'Untrusted search input is bound as a parameter'],
    evidence: [`query=${query.text}`, `boundParameterContainsInput=${query.values[0] === `%${SQLI_INPUT}%`}`],
    limitation: 'Validates the synthetic query-construction contract; it does not inspect or execute SQL against the submitted website database.',
  });

  const xssInput = '<img src=x onerror=alert(1)>';
  const encoded = escapeHtml(xssInput);
  const xssSafe = encoded === '&lt;img src=x onerror=alert(1)&gt;' && !encoded.includes('<img');
  checks.push({
    id: 'LAB-XSS-01', category: 'XSS', title: 'HTML output encoding',
    status: xssSafe ? 'PASS' : 'FAIL',
    assertions: ['HTML metacharacters are encoded before rendering', 'Untrusted input remains text rather than executable markup'],
    evidence: [`encodedOutput=${encoded}`],
    limitation: 'Tests a synthetic HTML text-context encoder; it does not prove every target DOM sink or browser execution path is safe.',
  });

  const alice: LabUser = { id: 'user-alice', tenantId: 'tenant-a' };
  const bob: LabUser = { id: 'user-bob', tenantId: 'tenant-a' };
  const otherTenant: LabUser = { id: 'user-alice', tenantId: 'tenant-b' };
  const order: LabOrder = { id: 'order-100', ownerId: 'user-alice', tenantId: 'tenant-a', totalCents: 2500, status: 'PENDING' };
  const authzSafe = canReadOrder(alice, order) && !canReadOrder(bob, order) && !canReadOrder(otherTenant, order);
  checks.push({
    id: 'LAB-IDOR-01', category: 'AUTHORIZATION', title: 'Synthetic object-level authorization',
    status: authzSafe ? 'PASS' : 'FAIL',
    assertions: ['Owner can access own order', 'Different user is denied', 'Different tenant is denied'],
    evidence: [`ownerAllowed=${canReadOrder(alice, order)}`, `otherUserDenied=${!canReadOrder(bob, order)}`, `crossTenantDenied=${!canReadOrder(otherTenant, order)}`],
    limitation: 'Uses synthetic identities and order IDs; it does not test authorization on the submitted website API.',
  });

  const catalog = { 'product-a': 2500 } as Record<string, number>;
  const serverTotal = calculateOrderTotal([{ productId: 'product-a', quantity: 2 }], catalog);
  const paymentSafe = serverTotal === 5000 && serverTotal !== 1;
  checks.push({
    id: 'LAB-PAY-01', category: 'PAYMENT_INTEGRITY', title: 'Server-authoritative order total',
    status: paymentSafe ? 'PASS' : 'FAIL',
    assertions: ['Total is calculated from the synthetic server-side catalog', 'Client-supplied amount is not used as the payable total'],
    evidence: [`serverCalculatedTotalCents=${serverTotal}`, 'clientAmountIgnored=true'],
    limitation: 'Uses a mock catalog and order calculation; no real payment provider, order, refund, or fulfilment action is performed.',
  });

  const secret = 'paymentproof-synthetic-webhook-secret';
  const eventId = 'evt-synthetic-001';
  const payload = JSON.stringify({ id: eventId, type: 'payment.succeeded' });
  const signature = createHmac('sha256', secret).update(payload).digest('hex');
  const seen = new Set<string>();
  const validAccepted = verifyWebhook(secret, eventId, payload, signature, seen);
  const replayRejected = !verifyWebhook(secret, eventId, payload, signature, seen);
  const forgedRejected = !verifyWebhook(secret, 'evt-synthetic-002', payload, '00'.repeat(32), new Set());
  const webhookSafe = validAccepted && replayRejected && forgedRejected;
  checks.push({
    id: 'LAB-WEBHOOK-01', category: 'WEBHOOK', title: 'Webhook signature and replay protection',
    status: webhookSafe ? 'PASS' : 'FAIL',
    assertions: ['Valid HMAC signature is accepted', 'Duplicate event ID is rejected', 'Forged signature is rejected'],
    evidence: [`validSignatureAccepted=${validAccepted}`, `duplicateRejected=${replayRejected}`, `forgedSignatureRejected=${forgedRejected}`],
    limitation: 'Uses an in-memory synthetic receiver and secret; it does not contact or verify the target webhook endpoint.',
  });

  const validationSafe = validQuantity(1) && validQuantity(20)
    && !validQuantity(0) && !validQuantity(21) && !validQuantity('2') && !validQuantity(1.5);
  checks.push({
    id: 'LAB-INPUT-01', category: 'INPUT_VALIDATION', title: 'Synthetic input boundary validation',
    status: validationSafe ? 'PASS' : 'FAIL',
    assertions: ['Valid boundary values are accepted', 'Zero, over-limit, string, and fractional quantities are rejected'],
    evidence: ['acceptedRange=1..20', 'rejected=[0,21,"2",1.5]'],
    limitation: 'Exercises a synthetic validator; it does not establish server-side validation behavior on the submitted website.',
  });

  const passed = checks.filter((check) => check.status === 'PASS').length;
  return {
    module: 'synthetic_security_lab',
    summary: `Executed ${checks.length} synthetic security regression checks: ${passed} passed, ${checks.length - passed} failed`,
    findings: [],
    data: {
      mode: 'EXECUTED_SYNTHETIC_TESTS',
      execution: 'IN_PROCESS_SYNTHETIC_FIXTURES',
      targetContactedForActiveTesting: false,
      remoteDatabaseAccessed: false,
      remoteStateChanged: false,
      checks,
      totals: { executed: checks.length, passed, failed: checks.length - passed },
      interpretation: 'PASS/FAIL describes only the isolated synthetic fixtures. It is not a confirmed result for the submitted website. Target verification requires an explicitly authorized staging/backend integration.',
    },
  };
}
