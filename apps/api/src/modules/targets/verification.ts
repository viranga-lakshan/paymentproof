import { promises as dns } from 'node:dns';
import type { DomainVerification, Target } from '@paymentproof/database';
import { NetworkPolicyError, safeFetch } from '@paymentproof/security-utils';
import { VERIFICATION_TXT_PREFIX, VERIFICATION_VALUE_PREFIX, VERIFICATION_WELL_KNOWN_PATH } from '@paymentproof/shared-types';
import { networkPolicyFor } from '../../lib/network';

export interface VerificationInstructions {
  method: DomainVerification['method'];
  expectedValue: string;
  dnsRecordName?: string;
  dnsRecordType?: 'TXT';
  fileUrl?: string;
  expiresAt: Date;
}

export function expectedValue(token: string): string {
  return `${VERIFICATION_VALUE_PREFIX}${token}`;
}

export function instructionsFor(target: Pick<Target, 'url' | 'domain'>, v: Pick<DomainVerification, 'method' | 'token' | 'expiresAt'>): VerificationInstructions {
  const value = expectedValue(v.token);
  if (v.method === 'DNS_TXT') {
    return { method: v.method, expectedValue: value, dnsRecordName: `${VERIFICATION_TXT_PREFIX}.${target.domain}`, dnsRecordType: 'TXT', expiresAt: v.expiresAt };
  }
  const origin = new URL(target.url).origin;
  return { method: v.method, expectedValue: value, fileUrl: `${origin}${VERIFICATION_WELL_KNOWN_PATH}`, expiresAt: v.expiresAt };
}

export type CheckOutcome = { ok: true } | { ok: false; reason: string };

/** Pluggable resolver so tests can exercise the DNS path deterministically. */
export type TxtResolver = (name: string) => Promise<string[][]>;
let txtResolver: TxtResolver = (name) => dns.resolveTxt(name);
export function setTxtResolverForTests(r: TxtResolver | null) {
  txtResolver = r ?? ((name) => dns.resolveTxt(name));
}

export async function checkVerification(target: Target, v: DomainVerification): Promise<CheckOutcome> {
  const want = expectedValue(v.token);
  if (v.method === 'DNS_TXT') {
    const name = `${VERIFICATION_TXT_PREFIX}.${target.domain}`;
    try {
      const records = await txtResolver(name);
      // A TXT record may be split into several character-strings; join them.
      return records.some((chunks) => chunks.join('').trim() === want)
        ? { ok: true }
        : { ok: false, reason: `TXT record at ${name} does not contain the expected value` };
    } catch (e) {
      const code = (e as { code?: string }).code;
      return { ok: false, reason: code === 'ENOTFOUND' || code === 'ENODATA' ? `No TXT record found at ${name}` : `DNS lookup failed (${code ?? 'error'})` };
    }
  }

  if (v.method === 'HTTP_FILE') {
    const url = `${new URL(target.url).origin}${VERIFICATION_WELL_KNOWN_PATH}`;
    // Scope = the exact target host only. Redirects to other hosts are refused.
    const policy = networkPolicyFor({ environment: target.environment, domain: target.domain, include: [target.domain] });
    try {
      const res = await safeFetch(url, policy, { timeoutMs: 8_000, maxBytes: 4_096, maxRedirects: 3, headers: { accept: 'text/plain' } });
      if (res.status !== 200) return { ok: false, reason: `Verification file returned HTTP ${res.status}` };
      const lines = res.body.toString('utf8').split(/\r?\n/).map((l) => l.trim());
      return lines.includes(want) ? { ok: true } : { ok: false, reason: 'Verification file does not contain the expected value' };
    } catch (e) {
      if (e instanceof NetworkPolicyError) return { ok: false, reason: `Request blocked by network policy: ${e.message}` };
      return { ok: false, reason: `Could not fetch verification file: ${(e as Error).message}` };
    }
  }

  return { ok: false, reason: `Verification method ${v.method} is not available yet` };
}
