import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { isLabHostAllowed } from '../../lib/network';

type FingerprintFinding = {
  code: string;
  title: string;
  severity: 'LOW' | 'INFORMATIONAL';
  confidence: 'HIGH' | 'MEDIUM';
  description: string;
  recommendation: string;
  evidence: Record<string, string | number | boolean>;
};

// Header whose value names (and often versions) a technology. Matching is by
// header name; the version banner (if any) is pulled out separately below.
const TECH_HEADERS = ['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator', 'x-drupal-cache', 'x-shopify-stage', 'x-magento-cache-debug'];

// A disclosed version banner looks like "nginx/1.18.0" or "PHP/8.1.2": a
// token followed by a slash/space and a dotted version number.
const VERSION_BANNER_RE = /([A-Za-z][\w.+-]*?)[\/ ](\d+\.\d+(?:\.\d+)*)/g;

const COOKIE_TECH: Array<{ re: RegExp; tech: string }> = [
  { re: /\bPHPSESSID=/i, tech: 'PHP' },
  { re: /\bJSESSIONID=/i, tech: 'Java (Servlet container)' },
  { re: /\bASP\.NET_SessionId=/i, tech: 'ASP.NET' },
  { re: /\blaravel_session=/i, tech: 'Laravel (PHP)' },
  { re: /\b_shopify_/i, tech: 'Shopify' },
  { re: /\bci_session=/i, tech: 'CodeIgniter (PHP)' },
];

const BODY_TECH: Array<{ re: RegExp; tech: string }> = [
  { re: /\/wp-content\/|\/wp-includes\/|wp-login\.php/i, tech: 'WordPress' },
  { re: /cdn\.shopify\.com|Shopify\.theme|myshopify\.com/i, tech: 'Shopify' },
  { re: /\/skin\/frontend\/|Mage\.|static\/version\d+\/frontend/i, tech: 'Magento' },
  { re: /\/sites\/default\/files\/|Drupal\.settings/i, tech: 'Drupal' },
  { re: /__NEXT_DATA__|\/_next\//i, tech: 'Next.js' },
  { re: /\/_nuxt\//i, tech: 'Nuxt.js' },
  { re: /data-reactroot|react(?:-dom)?\.(?:production|development)/i, tech: 'React' },
  { re: /ng-version=|angular\.min\.js/i, tech: 'Angular' },
];

const META_GENERATOR_RE = /<meta[^>]*\bname\s*=\s*["']generator["'][^>]*\bcontent\s*=\s*["']([^"']+)["']/i;

/**
 * Passive technology fingerprinting: a single homepage fetch, then stack
 * identification from response headers, Set-Cookie session-name hints, a
 * <meta name="generator"> tag, and well-known body/asset-path signatures.
 * Read-only and bounded — never probes extra paths. Produces an
 * INFORMATIONAL technology inventory, plus a LOW-severity finding for any
 * software version banner disclosed in a response header.
 */
export async function runTechFingerprint(targetUrl: string, approvedScope: string[]) {
  const policy: NetworkPolicy = { allowedHostPatterns: approvedScope, allowPrivateNetworks: isLabHostAllowed(new URL(targetUrl).hostname) };
  const findings: FingerprintFinding[] = [];
  const technologies = new Set<string>();
  const versionBanners: string[] = [];
  let requestsSent = 0;

  try {
    const res = await safeFetch(targetUrl, policy, { method: 'GET', timeoutMs: 8_000, maxBytes: 512 * 1024, maxRedirects: 3, headers: { accept: 'text/html,*/*' } });
    requestsSent += 1;
    const headers = res.headers;

    for (const name of TECH_HEADERS) {
      const raw = headers[name];
      if (!raw) continue;
      const value = Array.isArray(raw) ? raw.join(', ') : String(raw);
      technologies.add(`${value} (${name})`);
      for (const m of value.matchAll(VERSION_BANNER_RE)) {
        versionBanners.push(`${name}: ${m[1]}/${m[2]}`);
      }
    }

    const setCookie = (Array.isArray(headers['set-cookie']) ? headers['set-cookie'].join('; ') : headers['set-cookie']) ?? '';
    for (const { re, tech } of COOKIE_TECH) {
      if (re.test(setCookie)) technologies.add(tech);
    }

    const html = res.body.toString('utf8');
    for (const { re, tech } of BODY_TECH) {
      if (re.test(html)) technologies.add(tech);
    }
    const generator = html.match(META_GENERATOR_RE)?.[1];
    if (generator) technologies.add(`${generator.trim()} (meta generator)`);

    if (technologies.size > 0) {
      findings.push({
        code: 'TECH_STACK_FINGERPRINT',
        title: `Technology stack fingerprinted (${technologies.size} signal(s))`,
        severity: 'INFORMATIONAL',
        confidence: 'MEDIUM',
        description: `Passive fingerprinting of the homepage response identified: ${[...technologies].slice(0, 20).join('; ')}. This is reconnaissance context, not a vulnerability on its own — it tells a reviewer (and an attacker) which known-vulnerability classes to prioritize.`,
        recommendation: 'Review whether each disclosed technology needs to be externally identifiable. Consider suppressing unnecessary identifying headers/markers.',
        evidence: { technologies: [...technologies].slice(0, 20).join(' | ') },
      });
    }

    if (versionBanners.length > 0) {
      findings.push({
        code: 'VERSION_BANNER_DISCLOSED',
        title: 'Software version disclosed in response headers',
        severity: 'LOW',
        confidence: 'HIGH',
        description: `Response headers disclose exact software versions (${[...new Set(versionBanners)].slice(0, 10).join(', ')}). A precise version lets an attacker match the server directly against published CVEs for that build without any further probing.`,
        recommendation: 'Suppress or genericize version banners (e.g. server_tokens off in nginx, remove X-Powered-By, unset X-AspNet-Version).',
        evidence: { banners: [...new Set(versionBanners)].slice(0, 10).join(', ') },
      });
    }
  } catch {
    // Fail closed; module status reflects the failure via its own try/catch in worker.ts.
  }

  return {
    module: 'tech_fingerprint_safe',
    summary: technologies.size
      ? `Fingerprinted ${technologies.size} technology signal(s)${versionBanners.length ? `, including ${new Set(versionBanners).size} disclosed version banner(s)` : ''}`
      : 'No distinctive technology signals were observed on the homepage response',
    scopeNote: 'Read-only: a single homepage fetch, inspecting response headers, Set-Cookie names, a meta generator tag, and body/asset-path signatures. Never probes additional paths.',
    testedParameters: technologies.size,
    requestsSent,
    tested: [...technologies].slice(0, 20).map((t) => ({ technology: t })),
    findings,
  };
}
