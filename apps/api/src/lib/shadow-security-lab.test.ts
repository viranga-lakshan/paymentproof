import { describe, expect, it } from 'vitest';
import { shadowSecurityLabModule } from './shadow-security-lab';
import type { WebsiteCrawlReport } from './website-crawler';

const baseReport: WebsiteCrawlReport = {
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
};

describe('shadowSecurityLabModule', () => {
  it('creates six simulation-only scenarios without reporting vulnerabilities', () => {
    const result = shadowSecurityLabModule(baseReport);
    const scenarios = result.data.scenarios as Array<{ id: string; status: string }>;
    expect(scenarios).toHaveLength(6);
    expect(result.findings).toHaveLength(0);
    expect(result.data.mode).toBe('SIMULATION_ONLY');
    expect(result.data.targetContactedForActiveTesting).toBe(false);
    expect(result.data.remoteDatabaseAccessed).toBe(false);
    expect(result.data.remoteStateChanged).toBe(false);
  });

  it('links public API references to review scenarios without claiming exploitability', () => {
    const result = shadowSecurityLabModule({
      ...baseReport,
      apiDiscovery: [{
        endpoint: '/api/orders',
        methods: ['GET', 'POST'],
        sourceUrl: 'https://shop.example/app.js',
        category: 'order',
        authIndicators: [],
        requestFields: ['orderId'],
        responseFields: ['total'],
        evidenceSnippet: 'fetch("/api/orders")',
      }],
    });
    const scenarios = result.data.scenarios as Array<{ id: string; status: string; targetEvidence: string[] }>;
    const auth = scenarios.find((scenario) => scenario.id === 'SHADOW-AUTHZ-01');
    const payment = scenarios.find((scenario) => scenario.id === 'SHADOW-PAY-01');
    expect(auth?.status).toBe('REVIEW_REQUIRED');
    expect(payment?.status).toBe('REVIEW_REQUIRED');
    expect(result.findings).toHaveLength(0);
  });
});
