import type { TargetEnvironment } from '@paymentproof/database';
import { normalizeHost, type NetworkPolicy } from '@paymentproof/security-utils';
import { config } from '../config/env';

/** A host may use private-network egress only in local-lab mode, for allow-listed lab hosts. */
export function isLabHostAllowed(host: string): boolean {
  const cfg = config();
  return cfg.ALLOW_LOCAL_LAB && cfg.LAB_ALLOWED_HOSTS.includes(normalizeHost(host));
}

/**
 * Builds the egress policy for any outbound request made for a target or
 * assessment. Every scanner/verification request must go through this.
 */
export function networkPolicyFor(opts: {
  environment: TargetEnvironment;
  domain: string;
  include: readonly string[];
  exclude?: readonly string[];
}): NetworkPolicy {
  const lab = opts.environment === 'LOCAL_LAB' && isLabHostAllowed(opts.domain);
  return {
    allowedHostPatterns: opts.include,
    deniedHostPatterns: opts.exclude ?? [],
    allowPrivateNetworks: lab,
  };
}

/**
 * Policy for the public passive scanner (Mode A): any public hostname is in
 * scope — no Target/verification record required — but every address-safety
 * rule still applies in full (private/loopback/metadata ranges stay blocked,
 * each redirect hop is re-validated). allowPrivateNetworks is never set here,
 * except for the same config-gated local-lab allow-list already used by
 * Target domain verification (ALLOW_LOCAL_LAB + LAB_ALLOWED_HOSTS, off by
 * default and asserted off in production) — scoped to that one exact host,
 * never a blanket private-network bypass.
 */
export function publicScanPolicy(host: string): NetworkPolicy {
  if (isLabHostAllowed(host)) {
    return { allowedHostPatterns: [host], allowPrivateNetworks: true };
  }
  return { allowedHostPatterns: [], allowAnyPublicHost: true };
}
