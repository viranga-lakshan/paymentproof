import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import type { LookupFunction } from 'node:net';
import type { TLSSocket } from 'node:tls';
import { checkAddress, NetworkPolicyError, validateUrl, type NetworkPolicy } from './network-policy';

export interface SafeFetchOptions {
  method?: 'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'OPTIONS';
  headers?: Record<string, string>;
  body?: string | Buffer;
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
  followRedirects?: boolean;
  /** Observe (rather than reject) invalid certificates. Used by TLS inspection only. */
  allowInvalidCertificates?: boolean;
}

export interface RedirectHop {
  url: string;
  status: number;
  location: string;
}

export interface TlsObservation {
  authorized: boolean;
  authorizationError?: string;
  protocol: string | null;
  cipher?: string;
  subjectCN?: string;
  issuerCN?: string;
  validFrom?: string;
  validTo?: string;
  subjectAltNames?: string;
}

export interface SafeResponse {
  url: string;
  status: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
  truncated: boolean;
  redirects: RedirectHop[];
  remoteAddress: string | undefined;
  durationMs: number;
  tls?: TlsObservation;
}

const USER_AGENT = 'PaymentProof-Scanner/0.1 (+authorized-assessment)';

/**
 * DNS lookup that rejects any resolution containing a blocked address.
 * Because the socket connects to exactly the address returned here, the check
 * cannot be bypassed by DNS rebinding between "validate" and "connect".
 */
export function createPinnedLookup(allowPrivateNetworks: boolean): LookupFunction {
  return (hostname, options, callback) => {
    dns.lookup(hostname, { all: true, verbatim: true }, (err, addresses) => {
      if (err) return callback(err, '', 4);
      if (!addresses.length) {
        return callback(new NetworkPolicyError(`No addresses for ${hostname}`, 'DNS_FAILURE'), '', 4);
      }
      for (const a of addresses) {
        const verdict = checkAddress(a.address, allowPrivateNetworks);
        if (!verdict.allowed) {
          return callback(
            new NetworkPolicyError(`${hostname} resolves to a blocked address: ${verdict.reason}`, 'ADDRESS_BLOCKED'),
            '',
            4,
          );
        }
      }
      const wantAll = typeof options === 'object' && options !== null && (options as { all?: boolean }).all;
      if (wantAll) {
        (callback as unknown as (e: null, a: dns.LookupAddress[]) => void)(null, addresses);
      } else {
        const first = addresses[0]!;
        callback(null, first.address, first.family);
      }
    });
  };
}

function single(
  target: URL,
  policy: NetworkPolicy,
  opts: Required<Pick<SafeFetchOptions, 'method' | 'timeoutMs' | 'maxBytes'>> & SafeFetchOptions,
): Promise<Omit<SafeResponse, 'redirects' | 'url'>> {
  const started = Date.now();
  const isHttps = target.protocol === 'https:';
  const lib = isHttps ? https : http;
  return new Promise((resolve, reject) => {
    const bodyBuf = opts.body !== undefined
      ? (Buffer.isBuffer(opts.body) ? opts.body : Buffer.from(opts.body, 'utf8'))
      : undefined;
    const req = lib.request(
      target,
      {
        method: opts.method,
        headers: {
          'user-agent': USER_AGENT,
          accept: '*/*',
          ...(bodyBuf ? { 'content-length': String(bodyBuf.length) } : {}),
          ...opts.headers,
        },
        lookup: createPinnedLookup(Boolean(policy.allowPrivateNetworks)),
        timeout: opts.timeoutMs,
        ...(isHttps ? { rejectUnauthorized: !opts.allowInvalidCertificates } : {}),
      },
      (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        let truncated = false;
        let tls: TlsObservation | undefined;
        if (isHttps) {
          const sock = res.socket as TLSSocket;
          const cert = sock.getPeerCertificate?.();
          tls = {
            authorized: sock.authorized,
            authorizationError: sock.authorizationError ? String(sock.authorizationError) : undefined,
            protocol: sock.getProtocol?.() ?? null,
            cipher: sock.getCipher?.()?.name,
            subjectCN: cert?.subject?.CN as string | undefined,
            issuerCN: cert?.issuer?.CN as string | undefined,
            validFrom: cert?.valid_from,
            validTo: cert?.valid_to,
            subjectAltNames: cert?.subjectaltname,
          };
        }
        const remoteAddress = res.socket.remoteAddress;
        res.on('data', (chunk: Buffer) => {
          if (truncated) return;
          size += chunk.length;
          if (size > opts.maxBytes) {
            truncated = true;
            chunks.push(chunk.subarray(0, opts.maxBytes - (size - chunk.length)));
            res.destroy();
            return;
          }
          chunks.push(chunk);
        });
        const finish = () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks),
            truncated,
            remoteAddress,
            durationMs: Date.now() - started,
            tls,
          });
        res.on('end', finish);
        res.on('close', () => truncated && finish());
        res.on('error', (e) => (truncated ? finish() : reject(e)));
      },
    );
    req.on('timeout', () => req.destroy(new NetworkPolicyError('Request timed out', 'TIMEOUT')));
    req.on('error', reject);
    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}

/**
 * Policy-enforcing HTTP client. Every hop (initial URL + each redirect) is
 * re-validated against scope, port and address rules.
 */
export async function safeFetch(input: string, policy: NetworkPolicy, options: SafeFetchOptions = {}): Promise<SafeResponse> {
  const opts = {
    ...options,
    method: options.method ?? 'GET',
    timeoutMs: options.timeoutMs ?? 10_000,
    maxBytes: options.maxBytes ?? 2 * 1024 * 1024,
    maxRedirects: options.maxRedirects ?? 5,
    followRedirects: options.followRedirects ?? true,
  } as const;
  const redirects: RedirectHop[] = [];
  let current = validateUrl(input, policy).url;
  for (;;) {
    const res = await single(current, policy, opts);
    const location = res.headers.location;
    if (opts.followRedirects && res.status >= 300 && res.status < 400 && location) {
      if (redirects.length >= opts.maxRedirects) {
        throw new NetworkPolicyError('Too many redirects', 'TOO_MANY_REDIRECTS');
      }
      const next = new URL(location, current);
      redirects.push({ url: current.toString(), status: res.status, location: next.toString() });
      current = validateUrl(next, policy).url; // throws HOST_OUT_OF_SCOPE when escaping scope
      continue;
    }
    return { ...res, url: current.toString(), redirects };
  }
}
