import { describe, expect, it } from 'vitest';
import { apiSecurityIntelligenceModule } from './api-security-intelligence';
import type { WebsiteCrawlReport } from './website-crawler';

function report(overrides: Partial<WebsiteCrawlReport> = {}): WebsiteCrawlReport {
  return {
    scopeNote: 'read-only fixture',
    seedUrl: 'https://shop.example/',
    crawledHost: 'shop.example',
    stats: {
      pagesCrawled: 1,
      uniqueUrlsDiscovered: 1,
      skippedDuplicatesOrLoops: 0,
      skippedOutOfScope: 0,
      skippedDisallowedOrProtected: 0,
      resourcesInspected: 1,
      jsFilesInspected: 1,
      cssFilesInspected: 0,
      jsonConfigsInspected: 0,
      sourceMapsAccessible: 0,
      apiEndpointsDiscovered: 1,
      totalFindings: 0,
    },
    robots: { url: 'https://shop.example/robots.txt', found: false, disallowPaths: [], allowPaths: [], sitemapUrls: [], adminOrSensitiveDisallows: [] },
    sitemap: { urlsChecked: [], found: false, discoveredUrls: [] },
    categorizedPages: { homepage: [], product: [], cart: [], checkout: [], payment: [], login: [], registration: [], account: [], admin_reference: [], general: [] },
    inspectedResources: [{ url: 'https://shop.example/_next/static/app.js', kind: 'javascript', origin: 'same-origin', fetched: true, paymentRelated: false }],
    apiDiscovery: [{
      endpoint: '/api/profile',
      resolvedUrl: 'https://shop.example/api/profile',
      methods: ['GET'],
      sourceUrl: 'https://shop.example/app.js',
      category: 'auth',
      authIndicators: [],
      requestFields: [],
      responseFields: ['email', 'phone'],
      evidenceSnippet: '/api/profile',
    }],
    pages: [],
    ...overrides,
  } as WebsiteCrawlReport;
}

describe('apiSecurityIntelligenceModule', () => {
  it('flags sensitive API response fields without visible auth indicators for review', () => {
    const result = apiSecurityIntelligenceModule(report());
    expect(result.findings.some((f) => f.code === 'API_SENSITIVE_RESPONSE_AUTH_REVIEW')).toBe(true);
  });

  it('does not call an API vulnerability confirmed from static references', () => {
    const result = apiSecurityIntelligenceModule(report());
    expect(result.findings.every((f) => f.confidence === 'observed')).toBe(true);
    expect(result.data).toMatchObject({ scope: expect.stringContaining('no extra requests') });
  });

  it('fingerprints technologies from already inspected public asset URLs', () => {
    const result = apiSecurityIntelligenceModule(report());
    expect(result.data).toMatchObject({ technologies: ['Next.js'] });
  });

  it('reports state-changing API references without visible auth markers as review indicators', () => {
    const fixture = report({
      apiDiscovery: [{
        endpoint: '/api/orders',
        resolvedUrl: 'https://shop.example/api/orders',
        methods: ['POST', 'PATCH'],
        sourceUrl: 'https://shop.example/app.js',
        category: 'order',
        authIndicators: [],
        requestFields: ['orderId'],
        responseFields: [],
        evidenceSnippet: '/api/orders',
      }],
    });
    const result = apiSecurityIntelligenceModule(fixture);
    expect(result.findings.some((f) => f.code === 'API_MUTATION_AUTH_REVIEW')).toBe(true);
  });
});
