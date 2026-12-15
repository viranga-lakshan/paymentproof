/**
 * Redaction helpers applied before anything is persisted as evidence, logged,
 * or placed in a report. Defaults are deliberately aggressive.
 */

const SENSITIVE_HEADER = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token|stripe-signature|x-paypal-.*sig.*)$/i;
const SENSITIVE_KEY = /(pass(word)?|secret|token|api[-_]?key|authorization|cookie|session|cvv|cvc|card[-_]?number|pan|private[-_]?key|signature)/i;

// 13–19 digit sequences (optionally separated) that pass the Luhn check.
const PAN_CANDIDATE = /\b(?:\d[ -]?){12,18}\d\b/g;
const BEARER = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/g;
const STRIPE_KEY = /\b(sk|rk|pk|whsec)_(live|test)?_?[A-Za-z0-9]{8,}\b/g;
const JWT = /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/g;

export const REDACTED = '[REDACTED]';

function luhnValid(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

export function redactString(input: string): string {
  return input
    .replace(BEARER, (_m, scheme: string) => `${scheme} ${REDACTED}`)
    .replace(STRIPE_KEY, REDACTED)
    .replace(JWT, REDACTED)
    .replace(PAN_CANDIDATE, (m) => {
      const digits = m.replace(/[ -]/g, '');
      return digits.length >= 13 && digits.length <= 19 && luhnValid(digits) ? '[REDACTED-PAN]' : m;
    });
}

export function redactHeaders(headers: Record<string, string | string[] | undefined>): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue;
    if (SENSITIVE_HEADER.test(k)) {
      // For Set-Cookie we keep attribute names (Secure/HttpOnly/SameSite) but never the value.
      if (k.toLowerCase() === 'set-cookie') {
        const list = Array.isArray(v) ? v : [v];
        out[k] = list.map((c) => {
          const [pair, ...attrs] = c.split(';');
          const name = (pair ?? '').split('=')[0]?.trim() ?? '';
          return [`${name}=${REDACTED}`, ...attrs.map((a) => a.trim())].join('; ');
        });
      } else {
        out[k] = REDACTED;
      }
    } else {
      out[k] = Array.isArray(v) ? v.map(redactString) : redactString(v);
    }
  }
  return out;
}

export function redactObject<T>(value: T, depth = 0): T {
  if (depth > 20) return REDACTED as unknown as T;
  if (typeof value === 'string') return redactString(value) as unknown as T;
  if (Array.isArray(value)) return value.map((v) => redactObject(v, depth + 1)) as unknown as T;
  if (value && typeof value === 'object' && !(value instanceof Date)) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = SENSITIVE_KEY.test(k) ? REDACTED : redactObject(v, depth + 1);
    }
    return out as T;
  }
  return value;
}
