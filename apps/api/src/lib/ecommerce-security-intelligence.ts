import type { ScanFinding, ScanModule } from './scan-modules';
import type { WebsiteCrawlReport } from './website-crawler';

type CheckStatus = 'OBSERVED' | 'REVIEW' | 'NOT_OBSERVED' | 'NOT_VERIFIED';

interface FinancialCheck {
  id: string;
  title: string;
  status: CheckStatus;
  evidence: string[];
  explanation: string;
}

/**
 * Derives e-commerce transaction-security review indicators exclusively from
 * the crawler's already collected public HTML/JavaScript/API references.
 * It performs no endpoint requests, form submissions, authentication,
 * transaction changes, payment/refund actions, or authorization bypasses.
 */
export function ecommerceSecurityIntelligenceModule(report: WebsiteCrawlReport): ScanModule {
  const apis = report.apiDiscovery;
  const resources = report.inspectedResources;
  const pages = report.pages;
  const allPublicText = [
    ...pages.flatMap((page) => [page.url, page.title, ...page.clientValidationIndicators]),
    ...apis.flatMap((api) => [api.endpoint, api.evidenceSnippet, ...api.requestFields, ...api.responseFields]),
    ...resources.map((resource) => resource.url),
  ].join('\n');

  const priceRefs = apis.filter((api) =>
    /price|amount|total|discount|currency|cart|checkout/i.test(
      [api.endpoint, ...api.requestFields, ...api.responseFields, api.evidenceSnippet].join(' '),
    ),
  );
  const cartRefs = apis.filter((api) => /cart|basket|bag/i.test(api.endpoint));
  const paymentRefs = apis.filter((api) => /payment|checkout|charge|intent|transaction/i.test(
    [api.endpoint, api.category].join(' '),
  ));
  const orderRefs = apis.filter((api) => /order|purchase|checkout|fulfil|fulfill/i.test(
    [api.endpoint, api.category].join(' '),
  ));
  const refundRefs = apis.filter((api) => /refund|return-payment|reverse-payment/i.test(api.endpoint));
  const webhookRefs = apis.filter((api) => /webhook|callback|payment-notification/i.test(api.endpoint));
  const mutationRefs = apis.filter((api) => api.methods.some((method) => ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method.toUpperCase())));
  const clientPriceIndicator = /(?:\b(?:price|amount|totalPrice|unitPrice|discount_amount|order_total)\b)/i.test(allPublicText);
  const clientPaidIndicator = /(?:payment_status|isPaid|markPaid|orderStatus|paid\s*[:=])/i.test(allPublicText);

  const checks: FinancialCheck[] = [
    {
      id: 'PRICE_INTEGRITY',
      title: 'Price integrity / server-side price validation',
      status: clientPriceIndicator || priceRefs.length ? 'REVIEW' : 'NOT_VERIFIED',
      evidence: [...priceRefs.slice(0, 8).map((api) => api.endpoint), ...(clientPriceIndicator ? ['Public frontend references price/amount-related fields'] : [])],
      explanation: 'Public references can reveal where price values are used, but cannot establish whether the server recalculates prices from trusted product records.',
    },
    {
      id: 'CART_INTEGRITY',
      title: 'Cart integrity / quantity validation',
      status: cartRefs.length ? 'OBSERVED' : 'NOT_VERIFIED',
      evidence: cartRefs.slice(0, 8).map((api) => api.endpoint),
      explanation: 'Cart routes are public references only. Quantity limits, stock checks and cart ownership are not verified by this passive scan.',
    },
    {
      id: 'PAYMENT_VERIFICATION',
      title: 'Payment verification / paid-state handling',
      status: paymentRefs.length || clientPaidIndicator ? 'REVIEW' : 'NOT_VERIFIED',
      evidence: [...paymentRefs.slice(0, 8).map((api) => api.endpoint), ...(clientPaidIndicator ? ['Public frontend contains a payment/order status reference'] : [])],
      explanation: 'The scanner cannot verify provider signatures, server-to-server payment status, or whether a browser redirect can influence order state.',
    },
    {
      id: 'ORDER_INTEGRITY',
      title: 'Order integrity / payment-to-order consistency',
      status: orderRefs.length ? 'OBSERVED' : 'NOT_VERIFIED',
      evidence: orderRefs.slice(0, 8).map((api) => api.endpoint),
      explanation: 'Order-related routes were referenced publicly. Order ownership, state transitions and paid-before-fulfilment rules require backend verification.',
    },
    {
      id: 'REFUND_SECURITY',
      title: 'Refund security / refund authorization',
      status: refundRefs.length ? 'OBSERVED' : 'NOT_VERIFIED',
      evidence: refundRefs.slice(0, 8).map((api) => api.endpoint),
      explanation: 'No refund operation is attempted. Refund permissions, approval rules and provider-side refund status are not verifiable from public frontend references.',
    },
    {
      id: 'API_AUTHORIZATION',
      title: 'API authorization / user and order access controls',
      status: mutationRefs.length ? 'REVIEW' : 'NOT_VERIFIED',
      evidence: mutationRefs.slice(0, 12).map((api) => `${api.methods.join('/')} ${api.endpoint}`),
      explanation: 'State-changing API references are inventoried for owner review. No credentials are used and no protected resource is requested; server-side authorization is not tested.',
    },
    {
      id: 'WEBHOOK_SECURITY',
      title: 'Payment webhook security / signature and replay protection',
      status: webhookRefs.length ? 'OBSERVED' : 'NOT_VERIFIED',
      evidence: webhookRefs.slice(0, 8).map((api) => api.endpoint),
      explanation: 'Webhook references may be absent from public frontend code even when webhooks exist. Signature verification, timestamps, replay protection and idempotency require server configuration or code review.',
    },
  ];

  const findings: ScanFinding[] = checks
    .filter((check) => check.status === 'OBSERVED' || check.status === 'REVIEW')
    .map((check) => ({
      code: `ECOMMERCE_${check.id}_REVIEW`,
      title: check.title,
      severity: 'INFORMATIONAL',
      confidence: 'observed',
      description: `${check.explanation} Status: ${check.status}.`,
      recommendation: 'Review the relevant backend implementation and payment-provider configuration. Do not treat this public observation as proof of an exploitable weakness.',
      evidence: { checkId: check.id, status: check.status, references: check.evidence },
    }));

  return {
    module: 'ecommerce_security_intelligence',
    summary: `7 e-commerce security areas reviewed from public evidence; ${checks.filter((check) => check.status === 'NOT_VERIFIED').length} not verifiable from a public URL alone`,
    findings,
    data: {
      checks,
      scope: 'Public read-only evidence only. No API endpoints were invoked, no forms submitted, no credentials used, and no cart, order, payment, refund, or webhook state changed.',
      limitation: 'A URL-only scan cannot verify backend price authority, payment confirmation, order ownership, refund permissions, webhook signatures, or replay protection.',
    },
  };
}
