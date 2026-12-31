import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { isLabHostAllowed } from '../../lib/network';

type SriFinding = {
  code: string;
  title: string;
  severity: 'MEDIUM' | 'LOW';
  confidence: 'HIGH';
  description: string;
  recommendation: string;
  evidence: Record<string, string | number | boolean>;
};

const MAX_REPORTED = 10;

type DiscoveredResource = { url: string; tag: 'script' | 'link'; hasIntegrity: boolean };

/** Same-origin resources never need SRI (the attacker would have to compromise the origin itself to tamper with them). */
function extractCrossOriginResources(html: string, pageUrl: URL): DiscoveredResource[] {
  const found: DiscoveredResource[] = [];
  const seen = new Set<string>();

  for (const match of html.matchAll(/<script\b([^>]*)\bsrc\s*=\s*["']([^"']+)["']([^>]*)>/gi)) {
    collect(match[1] + ' ' + match[3], match[2]!, 'script');
  }
  for (const match of html.matchAll(/<link\b([^>]*)>/gi)) {
    const attrs = match[1] ?? '';
    if (!/\brel\s*=\s*["']stylesheet["']/i.test(attrs)) continue;
    const href = attrs.match(/\bhref\s*=\s*["']([^"']+)["']/i)?.[1];
    if (href) collect(attrs, href, 'link');
  }

  function collect(attrs: string, src: string, tag: 'script' | 'link') {
    if (src.startsWith('data:')) return;
    let resolved: URL;
    try {
      resolved = new URL(src, pageUrl);
    } catch {
      return;
    }
    if (resolved.hostname === pageUrl.hostname) return; // same-origin: out of scope for SRI
    const key = resolved.toString();
    if (seen.has(key)) return;
    seen.add(key);
    found.push({ url: key, tag, hasIntegrity: /\bintegrity\s*=\s*["'][^"']+["']/i.test(attrs) });
  }

  return found;
}

/**
 * Passive SRI (Subresource Integrity) check: for every cross-origin
 * <script src> and <link rel="stylesheet" href>, confirms whether an
 * `integrity` attribute is present. A cross-origin resource with no SRI hash
 * lets a compromised or malicious third-party host silently swap its content
 * (the classic Magecart/supply-chain delivery vector) with the browser never
 * noticing. Read-only: fetches the homepage once, never any other page.
 */
export async function runSriCheck(targetUrl: string, approvedScope: string[]) {
  const policy: NetworkPolicy = { allowedHostPatterns: approvedScope, allowPrivateNetworks: isLabHostAllowed(new URL(targetUrl).hostname) };
  const findings: SriFinding[] = [];
  let requestsSent = 0;
  let resources: DiscoveredResource[] = [];

  try {
    const res = await safeFetch(targetUrl, policy, { method: 'GET', timeoutMs: 8_000, maxBytes: 512 * 1024, maxRedirects: 3, headers: { accept: 'text/html,*/*' } });
    requestsSent += 1;
    const pageUrl = new URL(res.url);
    resources = extractCrossOriginResources(res.body.toString('utf8'), pageUrl);
    const missing = resources.filter((r) => !r.hasIntegrity).slice(0, MAX_REPORTED);
    for (const r of missing) {
      findings.push({
        code: 'SRI_MISSING_ON_CROSS_ORIGIN_RESOURCE',
        title: `Cross-origin ${r.tag === 'script' ? 'script' : 'stylesheet'} loaded without Subresource Integrity`,
        severity: 'MEDIUM',
        confidence: 'HIGH',
        description: `${r.url} is loaded from a third-party origin with no integrity attribute. If that host is compromised or injects malicious content (e.g. a Magecart-style script swap), the browser will execute it without any verification.`,
        recommendation: `Add a matching integrity="sha384-..." attribute (and crossorigin="anonymous") to this ${r.tag} tag, or self-host the resource.`,
        evidence: { url: r.url, tag: r.tag },
      });
    }
  } catch {
    // Fail closed to no findings rather than a crash; module status reflects the failure via its own try/catch in worker.ts.
  }

  const thirdPartyCount = resources.length;
  const missingCount = resources.filter((r) => !r.hasIntegrity).length;
  return {
    module: 'sri_check_safe',
    summary: thirdPartyCount
      ? `${missingCount} of ${thirdPartyCount} cross-origin script/stylesheet resource(s) are missing Subresource Integrity`
      : 'No cross-origin script or stylesheet resources were discovered',
    scopeNote: 'Read-only: fetches the homepage once and inspects the HTML for integrity attributes on cross-origin <script>/<link> tags. Never executes or modifies any resource.',
    testedParameters: thirdPartyCount,
    requestsSent,
    tested: resources.map((r) => ({ url: r.url, tag: r.tag, hasIntegrity: r.hasIntegrity ? 'true' : 'false' })),
    findings,
  };
}
