import ipaddr from 'ipaddr.js';
import { domainToASCII, domainToUnicode } from 'node:url';

/**
 * Network policy primitives shared by every component that makes outbound
 * requests on behalf of a customer (domain verification, scanners, workers).
 *
 * Design rules:
 *  - Only http/https, no embedded credentials.
 *  - Public mode: every resolved address must be globally routable unicast.
 *  - Local-lab mode: loopback / RFC1918 / ULA are permitted, but link-local
 *    (which includes cloud metadata at 169.254.169.254) never is.
 *  - Host must match the approved scope; redirects are re-validated hop by hop.
 */

export class NetworkPolicyError extends Error {
  constructor(
    message: string,
    public readonly code:
      | 'INVALID_URL'
      | 'PROTOCOL_NOT_ALLOWED'
      | 'CREDENTIALS_IN_URL'
      | 'PORT_NOT_ALLOWED'
      | 'HOST_OUT_OF_SCOPE'
      | 'ADDRESS_BLOCKED'
      | 'DNS_FAILURE'
      | 'TOO_MANY_REDIRECTS'
      | 'RESPONSE_TOO_LARGE'
      | 'TIMEOUT',
  ) {
    super(message);
    this.name = 'NetworkPolicyError';
  }
}

export interface NetworkPolicy {
  /**
   * Approved host patterns: exact host ("shop.example.com") or wildcard ("*.example.com").
   * Ignored when `allowAnyPublicHost` is true.
   */
  allowedHostPatterns: readonly string[];
  /** Explicit exclusions; take precedence over allowedHostPatterns and allowAnyPublicHost. */
  deniedHostPatterns?: readonly string[];
  /** Permit loopback/private ranges. Only ever true for local-lab targets. */
  allowPrivateNetworks?: boolean;
  /** Ports permitted for public targets. Lab mode permits any port. */
  allowedPorts?: readonly number[];
  /**
   * Skip the allow-list scope check entirely: any public hostname is in scope.
   * For the unauthenticated-target passive public scanner only (Mode A). Every
   * other check still applies in full — denied patterns, address-range
   * blocking (private/metadata/link-local), port rules and per-hop redirect
   * re-validation. Never combine with allowPrivateNetworks: that would let a
   * caller reach internal/metadata addresses with no scope restriction at all.
   */
  allowAnyPublicHost?: boolean;
}

export const DEFAULT_PUBLIC_PORTS: readonly number[] = [80, 443, 8080, 8443];

/** Well-known metadata endpoints, blocked unconditionally even in lab mode. */
const METADATA_ADDRESSES = new Set([
  '169.254.169.254',
  '169.254.170.2',
  '100.100.100.200',
  'fd00:ec2::254',
]);

const LAB_PERMITTED_RANGES = new Set(['loopback', 'private', 'uniqueLocal']);

/** Normalise a hostname to lower-case ASCII (punycode) without a trailing dot. */
export function normalizeHost(host: string): string {
  let h = host.trim().toLowerCase();
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  if (h.endsWith('.')) h = h.slice(0, -1);
  if (ipaddr.isValid(h)) return ipaddr.parse(h).toString();
  const ascii = domainToASCII(h);
  if (!ascii) throw new NetworkPolicyError(`Invalid hostname: ${host}`, 'INVALID_URL');
  return ascii;
}

export function hostToUnicode(asciiHost: string): string {
  return ipaddr.isValid(asciiHost) ? asciiHost : domainToUnicode(asciiHost) || asciiHost;
}

/** Validate a scope pattern; returns its normalised form. */
export function normalizeHostPattern(pattern: string): string {
  const p = pattern.trim().toLowerCase();
  if (p.startsWith('*.')) {
    const base = normalizeHost(p.slice(2));
    if (!base.includes('.') && base !== 'localhost') {
      throw new NetworkPolicyError(`Wildcard too broad: ${pattern}`, 'INVALID_URL');
    }
    return `*.${base}`;
  }
  if (p.includes('*')) throw new NetworkPolicyError(`Unsupported wildcard: ${pattern}`, 'INVALID_URL');
  return normalizeHost(p);
}

/** "*.example.com" matches sub-domains (not the apex); exact patterns match exactly. */
export function hostMatchesPattern(host: string, pattern: string): boolean {
  const h = normalizeHost(host);
  const p = normalizeHostPattern(pattern);
  if (p.startsWith('*.')) {
    const base = p.slice(2);
    return h.endsWith(`.${base}`) && h.length > base.length + 1;
  }
  return h === p;
}

export function isHostInScope(host: string, patterns: readonly string[]): boolean {
  return patterns.some((p) => hostMatchesPattern(host, p));
}

/** True when `inner` pattern is fully covered by at least one of `outer`. */
export function isPatternWithinScope(inner: string, outer: readonly string[]): boolean {
  const i = normalizeHostPattern(inner);
  return outer.some((o) => {
    const op = normalizeHostPattern(o);
    if (i === op) return true;
    if (op.startsWith('*.')) {
      const base = op.slice(2);
      const candidate = i.startsWith('*.') ? i.slice(2) : i;
      return candidate.endsWith(`.${base}`);
    }
    return false;
  });
}

export type AddressVerdict = { allowed: true } | { allowed: false; reason: string };

/** Classify a single resolved IP address under the policy. */
export function checkAddress(address: string, allowPrivateNetworks = false): AddressVerdict {
  if (!ipaddr.isValid(address)) return { allowed: false, reason: 'unparseable address' };
  // process() unwraps IPv4-mapped IPv6 (::ffff:10.0.0.1) to plain IPv4.
  const parsed = ipaddr.process(address);
  const normalized = parsed.toString();
  if (METADATA_ADDRESSES.has(normalized)) return { allowed: false, reason: 'cloud metadata endpoint' };
  const range = parsed.range();
  if (range === 'unicast') return { allowed: true };
  if (allowPrivateNetworks && LAB_PERMITTED_RANGES.has(range)) return { allowed: true };
  return { allowed: false, reason: `non-public address range (${range})` };
}

export interface ValidatedUrl {
  url: URL;
  host: string; // normalised ASCII host
  port: number;
  isIpLiteral: boolean;
}

/** Static checks (no DNS). DNS-time checks happen in the pinned lookup. */
export function validateUrl(input: string | URL, policy: NetworkPolicy): ValidatedUrl {
  if (policy.allowAnyPublicHost && policy.allowPrivateNetworks) {
    // Scope-free + private-network-allowed is "fetch any internal address on request" — never valid.
    throw new NetworkPolicyError('allowAnyPublicHost cannot be combined with allowPrivateNetworks', 'INVALID_URL');
  }
  let url: URL;
  try {
    url = typeof input === 'string' ? new URL(input) : new URL(input.toString());
  } catch {
    throw new NetworkPolicyError('URL could not be parsed', 'INVALID_URL');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new NetworkPolicyError(`Protocol ${url.protocol} is not allowed`, 'PROTOCOL_NOT_ALLOWED');
  }
  if (url.username || url.password) {
    throw new NetworkPolicyError('Credentials in URLs are not allowed', 'CREDENTIALS_IN_URL');
  }
  const host = normalizeHost(url.hostname);
  const port = url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80;
  if (!policy.allowPrivateNetworks) {
    const ports = policy.allowedPorts ?? DEFAULT_PUBLIC_PORTS;
    if (!ports.includes(port)) throw new NetworkPolicyError(`Port ${port} is not allowed`, 'PORT_NOT_ALLOWED');
  }
  const inScope = policy.allowAnyPublicHost || isHostInScope(host, policy.allowedHostPatterns);
  if (!inScope || isHostInScope(host, policy.deniedHostPatterns ?? [])) {
    throw new NetworkPolicyError(`Host ${host} is outside the approved scope`, 'HOST_OUT_OF_SCOPE');
  }
  const isIpLiteral = ipaddr.isValid(host);
  if (isIpLiteral) {
    const verdict = checkAddress(host, policy.allowPrivateNetworks);
    if (!verdict.allowed) throw new NetworkPolicyError(`Address blocked: ${verdict.reason}`, 'ADDRESS_BLOCKED');
  }
  return { url, host, port, isIpLiteral };
}
