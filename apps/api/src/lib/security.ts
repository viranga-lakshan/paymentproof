import { hash, verify } from '@node-rs/argon2';
import { hmacSha256Hex, SecretBox } from '@paymentproof/security-utils';
import { config } from '../config/env';

// OWASP-recommended argon2id parameters (19 MiB, t=2, p=1).
const ARGON_OPTS = { memoryCost: 19456, timeCost: 2, parallelism: 1, outputLen: 32 } as const;

export function hashPassword(password: string): Promise<string> {
  return hash(password, ARGON_OPTS);
}

export async function verifyPassword(passwordHash: string, password: string): Promise<boolean> {
  try {
    return await verify(passwordHash, password);
  } catch {
    return false;
  }
}

// Used to equalise timing when the account does not exist (prevents user enumeration).
let dummyHash: Promise<string> | undefined;
export async function burnPasswordCheck(password: string): Promise<void> {
  dummyHash ??= hashPassword('paymentproof-dummy-password-for-timing');
  await verifyPassword(await dummyHash, password);
}

let box: SecretBox | undefined;
export function secretBox(): SecretBox {
  box ??= new SecretBox(config().DATA_ENCRYPTION_KEY);
  return box;
}

/** Keyed hash of a client IP: lets us correlate abuse without storing raw addresses. */
export function hashIp(ip: string | undefined): string | undefined {
  if (!ip) return undefined;
  return hmacSha256Hex(Buffer.from(config().SESSION_SECRET, 'base64'), `ip:${ip}`).slice(0, 32);
}
