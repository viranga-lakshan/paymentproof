import { prisma } from '@paymentproof/database';
import type { ScanModule } from './scan-modules';
import { extractScripts } from './scan-modules';

/**
 * CHECKOUT_DISCOVERY: finds likely checkout/cart page links already present
 * in the homepage's own markup — never submits a form, adds to a cart, or
 * follows a link to place an order.
 */
const CHECKOUT_LINK_RE = /<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>/gi;
const CHECKOUT_PATH_HINTS = /\b(checkout|cart|basket|payment|billing|order)\b/i;

export function checkoutDiscoveryModule(html: string, pageUrl: URL): ScanModule {
  const found = new Set<string>();
  for (const match of html.matchAll(CHECKOUT_LINK_RE)) {
    const href = match[1]!;
    if (!CHECKOUT_PATH_HINTS.test(href)) continue;
    try {
      found.add(new URL(href, pageUrl).toString());
    } catch {
      // ignore unparsable hrefs
    }
  }
  return {
    module: 'checkout_discovery',
    summary: found.size ? `${found.size} likely checkout/cart link(s) found on the homepage` : 'No checkout/cart links found on the homepage',
    findings: [],
    data: { links: [...found] },
  };
}

/**
 * PROVIDER_DETECTION: matches the homepage's own script hosts, frame hosts
 * and inline markers against the seeded PaymentProvider signature registry
 * — all public evidence a browser already received, nothing more.
 */
export async function providerDetectionModule(html: string, pageUrl: URL): Promise<ScanModule> {
  const scripts = extractScripts(html, pageUrl);
  const scriptHosts = new Set([...scripts.keys()].map((u) => {
    try {
      return new URL(u).hostname;
    } catch {
      return '';
    }
  }));
  const frameHosts = new Set<string>();
  for (const match of html.matchAll(/<iframe\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi)) {
    try {
      frameHosts.add(new URL(match[1]!, pageUrl).hostname);
    } catch {
      // ignore
    }
  }

  const providers = await prisma.paymentProvider.findMany();
  const detected: Array<{ key: string; name: string; evidence: string[] }> = [];
  for (const p of providers) {
    const sig = p.detectionSignatures as { scriptHosts?: string[]; frameHosts?: string[]; markers?: string[] };
    const evidence: string[] = [];
    for (const h of sig.scriptHosts ?? []) if (scriptHosts.has(h)) evidence.push(`script host: ${h}`);
    for (const h of sig.frameHosts ?? []) if (frameHosts.has(h)) evidence.push(`frame host: ${h}`);
    for (const m of sig.markers ?? []) if (html.includes(m)) evidence.push(`marker: ${m}`);
    if (evidence.length) detected.push({ key: p.key, name: p.name, evidence });
  }
  return {
    module: 'provider_detection',
    summary: detected.length ? `${detected.length} payment provider signature(s) detected` : 'No known payment provider signatures detected',
    findings: [],
    data: { detected },
  };
}
