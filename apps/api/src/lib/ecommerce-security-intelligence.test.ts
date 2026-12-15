import { describe, expect, it } from 'vitest';
import { ecommerceSecurityIntelligenceModule } from './ecommerce-security-intelligence';
import type { WebsiteCrawlReport } from './website-crawler';

function report(overrides: Partial<WebsiteCrawlReport> = {}): WebsiteCrawlReport {
  return {
    scopeNote: 'public read-only',
    seedUrl: 'https://shop.example',
    crawledHost: 'shop.example',
    stats: {
      pagesCrawled: 1, uniqueUrlsDiscovered: 1, skippedDuplicatesOrLoops: 0,
      skippedOutOfScope: 0, skippedDisallowedOrProtected: 0, resourcesInspected: 0,
      jsFilesInspected: 0, cssFilesInspected: 0, jsonConfigsInspected: 0,
      sourceMapsAccessible: 0, apiEndpointsDiscovered: 0, totalFindings: 0,
    },
    robots: { url: 'https://shop.example/robots.txt', found: false, disallowPaths: [], allowPaths: [], sitemapUrls: [], adminOrSensitiveDisallows: [] },
    sitemap: { urlsChecked: [], found: false, discoveredUrls: [] },
    categorizedPages: { homepage: [], product: [], cart: [], checkout: [], payment: [], login: [], registration: [], account: [], admin_reference: [], general: [] },
    inspectedResources: [],
    apiDiscovery: [],
    pages: [],
    ...overrides,
  };
}

describe('ecommerceSecurityIntelligenceModule', () => {
  it('always reports all seven areas and marks backend-only checks as not verified', () => {
    const result = ecommerceSecurityIntelligenceModule(report());
    const checks = result.data.checks as Array<{ id: string; status: string }>;
    expect(checks.map((check) => check.id)).toEqual([
      'PRICE_INTEGRITY', 'CART_INTEGRITY', 'PAYMENT_VERIFICATION',
      'ORDER_INTEGRITY', 'REFUND_SECURITY', 'API_AUTHORIZATION', 'WEBHOOK_SECURITY',
    ]);
    expect(checks.every((check) => check.status === 'NOT_VERIFIED')).toBe(true);
  });

  it('classifies public cart and mutating API references as observations, not confirmed vulnerabilities', () => {
    const result = ecommerceSecurityIntelligenceModule(report({
      apiDiscovery: [{
        endpoint: '/cart/add',
        methods: ['POST'],
        sourceUrl: 'https://shop.example/assets/app.js',
        category: 'checkout',
        authIndicators: [],
        requestFields: ['id', 'quantity'],
        responseFields: [],
        evidenceSnippet: 'fetch("/cart/add", { method: "POST" })',
      }],
    }));
    const checks = result.data.checks as Array<{ id: string; status: string }>;
    expect(checks.find((check) => check.id === 'CART_INTEGRITY')?.status).toBe('OBSERVED');
    expect(checks.find((check) => check.id === 'API_AUTHORIZATION')?.status).toBe('REVIEW');
    expect(result.findings.every((finding) => finding.severity === 'INFORMATIONAL')).toBe(true);
  });
});
