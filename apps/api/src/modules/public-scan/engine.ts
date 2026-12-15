import { NetworkPolicyError, redactHeaders, safeFetch, type SafeResponse } from '@paymentproof/security-utils';
import { publicScanPolicy } from '../../lib/network';
import { availabilityModule, cookiesModule, dnsModule, headersModule, scoreOf, scriptsModule, tlsModule, type ScanModule } from '../../lib/scan-modules';
import { websiteCrawlModule } from '../../lib/website-crawler';
import { publicRiskIndicatorsModule } from '../../lib/public-risk-indicators';
import { activeIndicatorsModule } from '../../lib/active-indicators';
import { partCReviewModule } from '../../lib/part-c-review';
import { apiSecurityIntelligenceModule } from '../../lib/api-security-intelligence';
import { checkoutDiscoveryModule, providerDetectionModule } from '../../lib/checkout-discovery';
import { ecommerceSecurityIntelligenceModule } from '../../lib/ecommerce-security-intelligence';
import { shadowSecurityLabModule } from '../../lib/shadow-security-lab';
import { runSyntheticSecurityLab } from '../../lib/synthetic-security-lab';

/**
 * Passive public-website scanner (Mode A from the product spec).
 *
 * Scope, deliberately: every check here only reads information a normal
 * browser visit already receives — response headers, the TLS handshake,
 * Set-Cookie attribute flags (never values), public DNS records, publicly
 * linked internal pages, robots.txt/sitemap.xml, and publicly delivered
 * frontend JS/CSS/JSON/sourcemap assets. Nothing here authenticates,
 * brute-forces, submits forms, or otherwise changes state on the target.
 *
 * Every finding is a public observation, never a claim about internal
 * backend behaviour — see `confidence` and the module-level `scope` note.
 */

export interface PublicScanReport {
  requestedUrl: string;
  finalUrl: string;
  host: string;
  modules: ScanModule[];
  overallRiskScore: number;
}

export class PublicScanError extends Error {
  constructor(message: string, public readonly code: string) {
    super(message);
    this.name = 'PublicScanError';
  }
}

const MAX_HTML_BYTES = 2 * 1024 * 1024;

export async function runPublicScan(
  targetUrl: string,
  opts: { maxPages?: number; maxDepth?: number } = {},
): Promise<PublicScanReport> {
  let requestedHost: string;
  try {
    requestedHost = new URL(targetUrl).hostname;
  } catch {
    throw new PublicScanError('URL could not be parsed', 'INVALID_URL');
  }
  const policy = publicScanPolicy(requestedHost);
  let res: SafeResponse;
  try {
    res = await safeFetch(targetUrl, policy, { timeoutMs: 12_000, maxBytes: MAX_HTML_BYTES, maxRedirects: 5, headers: { accept: 'text/html,*/*' } });
  } catch (e) {
    if (e instanceof NetworkPolicyError) throw new PublicScanError(e.message, e.code);
    throw new PublicScanError((e as Error).message, 'FETCH_FAILED');
  }
  const finalUrl = new URL(res.url);
  const html = res.headers['content-type']?.toString().includes('html') ? res.body.toString('utf8') : '';
  const redacted = redactHeaders(res.headers as Record<string, string | string[] | undefined>);

  // Reuse the already-fetched homepage response and scope crawl strictly to the final host.
  const crawlPolicy = publicScanPolicy(finalUrl.hostname);
  const crawlModule = await websiteCrawlModule(res.url, {
    policy: crawlPolicy,
    maxPages: opts.maxPages ?? 12,
    maxDepth: opts.maxDepth ?? 2,
    maxResources: 16,
    rateLimitPerMinute: 120,
    initialSeedResponse: res,
  });

  const modules: ScanModule[] = [
    availabilityModule(res),
    tlsModule(finalUrl, res),
    headersModule(redacted),
    cookiesModule(redacted, finalUrl.protocol === 'https:'),
    await dnsModule(finalUrl.hostname),
    scriptsModule(html, finalUrl),
    publicRiskIndicatorsModule(html, finalUrl, res.headers as Record<string, string | string[] | undefined>),
    partCReviewModule(html, finalUrl, res.headers as Record<string, string | string[] | undefined>),
    checkoutDiscoveryModule(html, finalUrl),
    await providerDetectionModule(html, finalUrl),
    await activeIndicatorsModule(finalUrl, html, crawlPolicy),
    crawlModule,
    apiSecurityIntelligenceModule(crawlModule.data as unknown as import('../../lib/website-crawler').WebsiteCrawlReport),
    ecommerceSecurityIntelligenceModule(crawlModule.data as unknown as import('../../lib/website-crawler').WebsiteCrawlReport),
    shadowSecurityLabModule(crawlModule.data as unknown as import('../../lib/website-crawler').WebsiteCrawlReport),
    runSyntheticSecurityLab(),
  ];

  return { requestedUrl: targetUrl, finalUrl: res.url, host: finalUrl.hostname, modules, overallRiskScore: scoreOf(modules) };
}
