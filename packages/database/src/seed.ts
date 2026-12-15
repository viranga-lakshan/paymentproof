/**
 * Idempotent reference-data seed: roles, permissions, payment provider registry
 * and the PP-001 … PP-012 vulnerability catalogue. Contains no customer data.
 */
import { PERMISSIONS, ROLE_DEFINITIONS, type OrgRole, type Permission } from '@paymentproof/shared-types';
import { prisma, Severity } from './index';

const PROVIDERS = [
  {
    key: 'stripe',
    name: 'Stripe',
    docsUrl: 'https://docs.stripe.com/webhooks#verify-events',
    detectionSignatures: { scriptHosts: ['js.stripe.com', 'm.stripe.network'], frameHosts: ['js.stripe.com', 'checkout.stripe.com'], redirectHosts: ['checkout.stripe.com'], markers: ['Stripe(', 'data-stripe'] },
  },
  {
    key: 'paypal',
    name: 'PayPal',
    docsUrl: 'https://developer.paypal.com/api/rest/webhooks/',
    detectionSignatures: { scriptHosts: ['www.paypal.com', 'www.paypalobjects.com'], frameHosts: ['www.paypal.com'], redirectHosts: ['www.paypal.com'], markers: ['paypal.Buttons', 'data-paypal'] },
  },
  {
    key: 'payhere',
    name: 'PayHere',
    docsUrl: 'https://support.payhere.lk/api-&-mobile-sdk/payhere-checkout',
    detectionSignatures: { scriptHosts: ['www.payhere.lk', 'sandbox.payhere.lk'], frameHosts: [], redirectHosts: ['www.payhere.lk', 'sandbox.payhere.lk'], markers: ['payhere.startPayment', 'payhere.onCompleted'] },
  },
  {
    key: 'woocommerce',
    name: 'WooCommerce payment plugins',
    docsUrl: 'https://woocommerce.com/document/payments/',
    detectionSignatures: { scriptHosts: [], frameHosts: [], redirectHosts: [], markers: ['woocommerce-checkout', 'wc-ajax=', 'wc_checkout_params'] },
  },
  {
    key: 'shopify',
    name: 'Shopify Payments / Shopify checkout',
    docsUrl: 'https://shopify.dev/docs/apps/build/webhooks',
    detectionSignatures: { scriptHosts: ['cdn.shopify.com'], frameHosts: ['checkout.shopify.com'], redirectHosts: ['checkout.shopify.com'], markers: ['Shopify.Checkout', 'Shopify.shop'] },
  },
  {
    key: 'generic-hosted',
    name: 'Generic hosted payment page',
    docsUrl: null,
    detectionSignatures: { scriptHosts: [], frameHosts: [], redirectHosts: [], markers: ['payment_url', 'hosted-payment', 'checkout-session'] },
  },
];

const CATALOGUE: Array<{ code: string; title: string; description: string; defaultSeverity: Severity; cwe: string; remediation: string; retestGuidance: string }> = [
  { code: 'PP-001', title: 'Order marked paid from frontend success signal', description: 'The backend accepts a client-side payment-success message as proof of payment.', defaultSeverity: Severity.CRITICAL, cwe: 'CWE-602', remediation: 'Confirm payment server-side with the provider (API retrieval or verified webhook) before changing order state.', retestGuidance: 'Replay PP-001 against the fixed build; the order must remain unpaid without a verified provider record.' },
  { code: 'PP-002', title: 'Webhook signature not verified', description: 'Payment webhooks are processed without validating the provider signature over the exact raw body.', defaultSeverity: Severity.CRITICAL, cwe: 'CWE-345', remediation: "Verify signatures with the provider's official library using the raw request body and the endpoint secret; enforce timestamp tolerance.", retestGuidance: 'Send an event with an invalid signature; the endpoint must reject it with no state change.' },
  { code: 'PP-003', title: 'Payment amount or currency not validated', description: 'Orders are marked paid when the trusted payment amount/currency does not match the order total.', defaultSeverity: Severity.HIGH, cwe: 'CWE-840', remediation: 'Compare the provider-reported amount and currency to the server-side order total before marking paid.', retestGuidance: 'Simulate an amount mismatch in sandbox; the order must not transition to paid.' },
  { code: 'PP-004', title: 'Duplicate payment events processed', description: 'Re-delivery of the same event causes repeated state transitions or fulfilment.', defaultSeverity: Severity.MEDIUM, cwe: 'CWE-837', remediation: 'Store processed event IDs and apply transitions idempotently inside a transaction.', retestGuidance: 'Deliver the same event twice; exactly one transition must occur.' },
  { code: 'PP-005', title: 'Failed or cancelled payment authorizes order', description: 'Declined, failed or cancelled transactions can still mark orders as paid.', defaultSeverity: Severity.CRITICAL, cwe: 'CWE-754', remediation: 'Only treat explicit, verified success statuses as paid; default-deny all other statuses.', retestGuidance: 'Simulate declined and cancelled payments; orders must remain unpaid.' },
  { code: 'PP-006', title: 'Transaction ID not bound to order context', description: 'A transaction belonging to another order, customer or merchant is accepted.', defaultSeverity: Severity.HIGH, cwe: 'CWE-639', remediation: 'Bind transactions to merchant, order and customer and verify all three on confirmation.', retestGuidance: "Submit another order's transaction ID; it must be rejected." },
  { code: 'PP-007', title: 'Invalid order state transition permitted', description: 'Orders can move between states that the payment lifecycle does not allow.', defaultSeverity: Severity.HIGH, cwe: 'CWE-841', remediation: 'Enforce an explicit state machine server-side; reject undefined transitions.', retestGuidance: 'Attempt each forbidden transition; all must be rejected.' },
  { code: 'PP-008', title: 'Order confirmation trusts browser response', description: 'Order confirmation is granted based on an untrusted browser redirect or response.', defaultSeverity: Severity.HIGH, cwe: 'CWE-602', remediation: 'Render confirmation only from server-side verified payment state.', retestGuidance: 'Visit the confirmation route with forged parameters; no confirmation must be issued.' },
  { code: 'PP-009', title: 'Fulfilment released without verified payment', description: 'The fulfilment system receives release authorization before payment is verified.', defaultSeverity: Severity.CRITICAL, cwe: 'CWE-284', remediation: 'Gate fulfilment release on a verified payment record, checked by the fulfilment service itself.', retestGuidance: 'Attempt release on an unpaid lab order; the mock warehouse must refuse.' },
  { code: 'PP-010', title: 'Subscription billing integrity weakness', description: 'Subscription amount, interval or cancellation is not validated server-side.', defaultSeverity: Severity.HIGH, cwe: 'CWE-840', remediation: 'Derive plan price and interval from server-side catalogue; verify provider subscription objects.', retestGuidance: 'Alter plan parameters client-side; the server must ignore them.' },
  { code: 'PP-011', title: 'Payment configuration changes insufficiently controlled', description: 'Sensitive payment settings can change without MFA, permission checks or audit records.', defaultSeverity: Severity.HIGH, cwe: 'CWE-778', remediation: 'Require MFA and least-privilege roles for payment settings; log every change immutably.', retestGuidance: 'Review audit trail completeness and permission enforcement for configuration changes.' },
  { code: 'PP-012', title: 'Transaction reconciliation inconsistency', description: 'Order, gateway transaction, webhook, backend record and fulfilment disagree.', defaultSeverity: Severity.MEDIUM, cwe: 'CWE-20', remediation: 'Run scheduled reconciliation across all records and alert on mismatches.', retestGuidance: 'Re-run reconciliation; all records must agree.' },
];

async function main() {
  for (const [key, description] of Object.entries(PERMISSIONS)) {
    await prisma.permission.upsert({ where: { key }, create: { key, description }, update: { description } });
  }
  const permissions = await prisma.permission.findMany();
  const permId = new Map(permissions.map((p) => [p.key as Permission, p.id]));

  for (const [key, def] of Object.entries(ROLE_DEFINITIONS) as Array<[OrgRole, (typeof ROLE_DEFINITIONS)[OrgRole]]>) {
    const role = await prisma.role.upsert({
      where: { key },
      create: { key, name: def.name, description: def.description, privileged: def.privileged },
      update: { name: def.name, description: def.description, privileged: def.privileged },
    });
    await prisma.$transaction([
      prisma.rolePermission.deleteMany({ where: { roleId: role.id } }),
      prisma.rolePermission.createMany({ data: def.permissions.map((p) => ({ roleId: role.id, permissionId: permId.get(p)! })) }),
    ]);
  }

  for (const p of PROVIDERS) {
    await prisma.paymentProvider.upsert({ where: { key: p.key }, create: p, update: p });
  }
  for (const v of CATALOGUE) {
    await prisma.vulnerability.upsert({ where: { code: v.code }, create: v, update: v });
  }
  console.log(`Seeded ${permissions.length} permissions, ${Object.keys(ROLE_DEFINITIONS).length} roles, ${PROVIDERS.length} providers, ${CATALOGUE.length} catalogue entries.`);
}

main()
  .catch((e) => {
    console.error(e);
    process.exitCode = 1;
  })
  .finally(() => prisma.$disconnect());
