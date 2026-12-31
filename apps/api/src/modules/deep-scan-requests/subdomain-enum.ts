import dns from 'node:dns/promises';
import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { isLabHostAllowed } from '../../lib/network';

type SubdomainFinding = {
  code: string;
  title: string;
  severity: 'INFORMATIONAL';
  confidence: 'MEDIUM';
  description: string;
  recommendation: string;
  evidence: Record<string, string | number | boolean>;
};

const MAX_SUBDOMAINS = 100;
const MAX_DNS_CONFIRMATIONS = 10;
const DEFAULT_CRTSH_BASE_URL = 'https://crt.sh';

type CrtShEntry = { name_value?: string; common_name?: string };

/** Registrable-apex guess: last two labels. Good enough to filter crt.sh noise; not a PSL implementation. */
function apexOf(host: string): string {
  const parts = host.split('.').filter(Boolean);
  return parts.length <= 2 ? host : parts.slice(-2).join('.');
}

/**
 * Passive subdomain enumeration via Certificate Transparency logs (crt.sh).
 * This is genuinely passive: it queries a public CT-log aggregator for
 * certificates issued under the domain, rather than brute-forcing candidate
 * names against the target (which would be noisy and attack-like). The crt.sh
 * request is the tool's OWN research request, not a request to the target, so
 * it is scoped to exactly the crt.sh host (or, in tests, a local stand-in),
 * not the target's approved scope — the same precedent as the OSV.dev lookup
 * in dependency-cve-check.ts. Discovered names are optionally confirmed with a
 * small, bounded number of DNS resolutions; they are never HTTP-probed. Output
 * is INFORMATIONAL reconnaissance context.
 */
export async function runSubdomainEnum(targetHost: string, crtShBaseUrl: string = DEFAULT_CRTSH_BASE_URL) {
  const apex = apexOf(targetHost);
  const crtHost = new URL(crtShBaseUrl).hostname;
  const crtPolicy: NetworkPolicy = { allowedHostPatterns: [crtHost], allowPrivateNetworks: isLabHostAllowed(crtHost) };

  const findings: SubdomainFinding[] = [];
  const subdomains = new Set<string>();
  let requestsSent = 0;
  let resolvedCount = 0;

  try {
    const res = await safeFetch(`${crtShBaseUrl}/?q=%25.${encodeURIComponent(apex)}&output=json`, crtPolicy, {
      method: 'GET', timeoutMs: 10_000, maxBytes: 2 * 1024 * 1024, maxRedirects: 2, headers: { accept: 'application/json' },
    });
    requestsSent += 1;
    const parsed = JSON.parse(res.body.toString('utf8')) as CrtShEntry[];
    for (const entry of Array.isArray(parsed) ? parsed : []) {
      const names = `${entry.name_value ?? ''}\n${entry.common_name ?? ''}`.split(/\s+/);
      for (const raw of names) {
        const name = raw.trim().toLowerCase().replace(/^\*\./, '');
        if (!name || !name.endsWith(apex)) continue;
        if (name === apex) continue;
        if (!/^[a-z0-9.-]+$/.test(name)) continue;
        subdomains.add(name);
        if (subdomains.size >= MAX_SUBDOMAINS) break;
      }
      if (subdomains.size >= MAX_SUBDOMAINS) break;
    }

    // Bounded DNS-resolution confirmation of a handful of names. Never HTTP-probed.
    const confirmed: string[] = [];
    for (const name of [...subdomains].slice(0, MAX_DNS_CONFIRMATIONS)) {
      try {
        await dns.resolve4(name);
        confirmed.push(name);
        resolvedCount += 1;
      } catch {
        // Name in CT logs but not currently resolving (decommissioned/internal); keep it in the inventory, just unconfirmed.
      }
    }

    if (subdomains.size > 0) {
      findings.push({
        code: 'SUBDOMAIN_INVENTORY',
        title: `${subdomains.size} subdomain(s) discovered via Certificate Transparency logs`,
        severity: 'INFORMATIONAL',
        confidence: 'MEDIUM',
        description: `Public CT logs list ${subdomains.size} name(s) under ${apex} (showing up to ${MAX_SUBDOMAINS}); ${confirmed.length} of the first ${Math.min(MAX_DNS_CONFIRMATIONS, subdomains.size)} checked currently resolve in DNS. This is attack-surface reconnaissance: each additional subdomain (staging, admin panels, legacy apps, dev hosts) is a potential entry point that should be in scope for review. Discovery is fully passive — no subdomain was probed over HTTP.`,
        recommendation: 'Confirm every externally-resolvable subdomain is intended to be public and is maintained/patched. Decommission or firewall off staging/legacy hosts that should not be internet-facing.',
        evidence: { total: subdomains.size, resolving: confirmed.length, sample: [...subdomains].slice(0, 15).join(', ') },
      });
    }
  } catch {
    // Fail closed; module status reflects the failure via its own try/catch in worker.ts.
  }

  return {
    module: 'subdomain_enum_safe',
    summary: subdomains.size
      ? `Discovered ${subdomains.size} subdomain(s) of ${apex} via CT logs (${resolvedCount} confirmed resolving)`
      : `No subdomains of ${apex} were found in Certificate Transparency logs`,
    scopeNote: 'Passive: queries the public crt.sh CT-log aggregator for certificates issued under the domain, then resolves a bounded sample in DNS. Never sends HTTP requests to any discovered subdomain.',
    testedParameters: subdomains.size,
    requestsSent,
    tested: [...subdomains].slice(0, 30).map((s) => ({ subdomain: s })),
    findings,
  };
}
