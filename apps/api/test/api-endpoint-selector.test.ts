import { describe, expect, it } from 'vitest';
import { isLikelyApiEndpoint, selectApiAuthzPaths } from '../src/modules/deep-scan-requests/api-endpoint-selector';
import { startLabSite } from './helpers';

describe('API endpoint noise filter and optional SLM selector', () => {
  it('filters out static assets, Next.js chunks, Partytown proxies, and locale roots', () => {
    expect(isLikelyApiEndpoint('/_next/static/css/app.css')).toBe(false);
    expect(isLikelyApiEndpoint('/prod/_next/static/chunks/main.js')).toBe(false);
    expect(isLikelyApiEndpoint('/~partytown/proxytown')).toBe(false);
    expect(isLikelyApiEndpoint('/api')).toBe(false);
    expect(isLikelyApiEndpoint('/v1')).toBe(false);
    expect(isLikelyApiEndpoint('/v2')).toBe(false);
    expect(isLikelyApiEndpoint('/')).toBe(false);
    expect(isLikelyApiEndpoint('/fr-ca')).toBe(false);
    expect(isLikelyApiEndpoint('/api/me')).toBe(true);
    expect(isLikelyApiEndpoint('/api/v1/orders/42')).toBe(true);
    expect(isLikelyApiEndpoint('/graphql')).toBe(true);
  });

  it('selects best auth, owner, and cross-tenant paths deterministically when SLM is unset', async () => {
    const selected = await selectApiAuthzPaths([
      '/prod/_next/static/css/9950ca61cab08039.css',
      '/~partytown/proxytown',
      '/uk',
      '/api/partytown-script-proxy',
      '/api/v1/users/me',
      '/api/v1/orders/101',
    ]);

    expect(selected.source).toBe('heuristic');
    expect(selected.unauthenticatedPath).toBe('/api/v1/users/me');
    expect(selected.ownerResourcePath).toBe('/api/v1/orders/101');
    expect(selected.crossTenantResourcePath).toBe('/api/v1/orders/101');
  });

  it('uses local SLM when configured and rejects hallucinated paths not in candidates', async () => {
    const slm = await startLabSite((req, res) => {
      if (req.url === '/api/generate' && req.method === 'POST') {
        res.writeHead(200, { 'content-type': 'application/json' }).end(
          JSON.stringify({
            response: JSON.stringify({
              unauthenticatedPath: '/api/session/me',
              ownerResourcePath: '/api/billing/invoices/7',
              crossTenantResourcePath: '/api/invented/hallucinated-path',
            }),
          }),
        );
        return;
      }
      res.writeHead(404).end();
    }, 8083);

    try {
      const selected = await selectApiAuthzPaths(
        ['/_next/static/app.js', '/api/session/me', '/api/billing/invoices/7'],
        { slmBaseUrl: slm.url, slmModel: 'qwen2.5:1.5b' },
      );

      expect(selected.source).toBe('slm');
      expect(selected.unauthenticatedPath).toBe('/api/session/me');
      expect(selected.ownerResourcePath).toBe('/api/billing/invoices/7');
      // Hallucinated path must be rejected in favor of deterministic fallback from candidates
      expect(selected.crossTenantResourcePath).toBe('/api/billing/invoices/7');
    } finally {
      await slm.close();
    }
  });
});
