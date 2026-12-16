import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  base32Decode,
  base32Encode,
  canonicalJson,
  checkAddress,
  generateTotp,
  hostMatchesPattern,
  hotp,
  isPatternWithinScope,
  NetworkPolicyError,
  normalizeHost,
  redactHeaders,
  redactObject,
  redactString,
  safeFetch,
  SecretBox,
  validateUrl,
  verifyTotp,
} from '../src';

describe('TOTP (RFC 4226 / 6238)', () => {
  const rfcSecret = Buffer.from('12345678901234567890');

  it('matches RFC 4226 HOTP test vectors', () => {
    const expected = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
    expected.forEach((code, counter) => expect(hotp(rfcSecret, counter)).toBe(code));
  });

  it('round-trips base32', () => {
    expect(base32Decode(base32Encode(rfcSecret)).equals(rfcSecret)).toBe(true);
    expect(base32Encode(rfcSecret)).toBe('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  });

  it('verifies within window and rejects replay of the same step', () => {
    const secret = base32Encode(rfcSecret);
    const now = 1_700_000_000_000;
    const code = generateTotp(secret, now);
    const first = verifyTotp(secret, code, { nowMs: now });
    expect(first.valid).toBe(true);
    const step = first.valid ? first.step : -1;
    expect(verifyTotp(secret, code, { nowMs: now, lastUsedStep: step }).valid).toBe(false);
    expect(verifyTotp(secret, '000000', { nowMs: now }).valid).toBe(false);
    expect(verifyTotp(secret, 'abc', { nowMs: now }).valid).toBe(false);
  });
});

describe('address classification (SSRF)', () => {
  it.each([
    '127.0.0.1',
    '10.1.2.3',
    '172.16.0.1',
    '192.168.1.1',
    '169.254.169.254',
    '100.64.0.1',
    '0.0.0.0',
    '224.0.0.1',
    '::1',
    'fe80::1',
    'fc00::1',
    '::ffff:127.0.0.1',
    '::ffff:169.254.169.254',
  ])('blocks %s in public mode', (ip) => {
    expect(checkAddress(ip).allowed).toBe(false);
  });

  it.each(['93.184.216.34', '1.1.1.1', '2606:4700:4700::1111'])('allows public %s', (ip) => {
    expect(checkAddress(ip).allowed).toBe(true);
  });

  it('lab mode permits loopback/private but never metadata or link-local', () => {
    expect(checkAddress('127.0.0.1', true).allowed).toBe(true);
    expect(checkAddress('192.168.0.10', true).allowed).toBe(true);
    expect(checkAddress('169.254.169.254', true).allowed).toBe(false);
    expect(checkAddress('fe80::1', true).allowed).toBe(false);
    expect(checkAddress('fd00:ec2::254', true).allowed).toBe(false);
  });
});

describe('URL validation & scope', () => {
  const policy = { allowedHostPatterns: ['shop.example.com', '*.example.org'] };

  it('accepts in-scope URLs', () => {
    expect(validateUrl('https://shop.example.com/checkout', policy).host).toBe('shop.example.com');
    expect(validateUrl('https://pay.example.org/', policy).host).toBe('pay.example.org');
  });

  it.each([
    ['ftp://shop.example.com', 'PROTOCOL_NOT_ALLOWED'],
    ['file:///etc/passwd', 'PROTOCOL_NOT_ALLOWED'],
    ['https://user:pw@shop.example.com', 'CREDENTIALS_IN_URL'],
    ['https://evil.com', 'HOST_OUT_OF_SCOPE'],
    ['https://shop.example.com.evil.com', 'HOST_OUT_OF_SCOPE'],
    ['https://example.org', 'HOST_OUT_OF_SCOPE'],
    ['https://shop.example.com:22', 'PORT_NOT_ALLOWED'],
  ])('rejects %s (%s)', (url, code) => {
    try {
      validateUrl(url, policy);
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(NetworkPolicyError);
      expect((e as NetworkPolicyError).code).toBe(code);
    }
  });

  it('blocks IP literals including obfuscated encodings', () => {
    const p = { allowedHostPatterns: ['127.0.0.1', '169.254.169.254'] };
    expect(() => validateUrl('http://127.0.0.1/', p)).toThrow(/blocked/);
    expect(() => validateUrl('http://0x7f.0.0.1/', p)).toThrow(/blocked/); // WHATWG normalises to 127.0.0.1
    expect(() => validateUrl('http://2130706433/', p)).toThrow(/blocked/);
    expect(() => validateUrl('http://169.254.169.254/latest/meta-data', p)).toThrow(/blocked/);
  });

  it('allowAnyPublicHost accepts any public host but still enforces address and port rules', () => {
    const p = { allowedHostPatterns: [], allowAnyPublicHost: true };
    expect(validateUrl('https://totally-unlisted-example.test/', p).host).toBe('totally-unlisted-example.test');
    expect(validateUrl('https://another-random-site.test/', p).host).toBe('another-random-site.test');
    // Still blocks private/loopback/metadata addresses — scope-free is not safety-free.
    expect(() => validateUrl('http://127.0.0.1/', p)).toThrow(/blocked/);
    expect(() => validateUrl('http://169.254.169.254/', p)).toThrow(/blocked/);
    expect(() => validateUrl('http://10.0.0.5/', p)).toThrow(/blocked/);
    // Still blocks disallowed ports and credentials.
    expect(() => validateUrl('https://example.test:2222/', p)).toThrow(/Port 2222/);
    expect(() => validateUrl('https://user:pw@example.test/', p)).toThrow(/Credentials/);
    // Explicit deny-list still wins even with allowAnyPublicHost.
    const denied = { ...p, deniedHostPatterns: ['blocked.example.test'] };
    expect(() => validateUrl('https://blocked.example.test/', denied)).toThrow(/outside the approved scope/);
  });

  it('refuses to combine allowAnyPublicHost with allowPrivateNetworks', () => {
    const p = { allowedHostPatterns: [], allowAnyPublicHost: true, allowPrivateNetworks: true };
    expect(() => validateUrl('https://example.test/', p)).toThrow(/cannot be combined/);
  });

  it('normalises internationalised domains to punycode', () => {
    expect(normalizeHost('Bücher.Example.')).toBe('xn--bcher-kva.example');
    expect(hostMatchesPattern('xn--bcher-kva.example', 'bücher.example')).toBe(true);
  });

  it('wildcards match sub-domains only', () => {
    expect(hostMatchesPattern('a.example.com', '*.example.com')).toBe(true);
    expect(hostMatchesPattern('example.com', '*.example.com')).toBe(false);
    expect(hostMatchesPattern('badexample.com', '*.example.com')).toBe(false);
    expect(() => hostMatchesPattern('a.com', '*.com')).toThrow();
  });

  it('checks scope containment', () => {
    expect(isPatternWithinScope('checkout.example.com', ['*.example.com'])).toBe(true);
    expect(isPatternWithinScope('*.api.example.com', ['*.example.com'])).toBe(true);
    expect(isPatternWithinScope('example.com', ['*.example.com'])).toBe(false);
    expect(isPatternWithinScope('other.com', ['example.com'])).toBe(false);
  });
});

describe('safeFetch against a local server', () => {
  let server: http.Server;
  let port = 0;

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      if (req.url === '/redirect-out') {
        res.writeHead(302, { location: 'http://evil.example.net/' });
        return res.end();
      }
      if (req.url === '/redirect-in') {
        res.writeHead(301, { location: '/final' });
        return res.end();
      }
      if (req.url === '/big') {
        res.writeHead(200);
        return res.end(Buffer.alloc(5000, 97));
      }
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('ok');
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    port = (server.address() as AddressInfo).port;
  });
  afterAll(() => new Promise<void>((r) => server.close(() => r())));

  it('refuses loopback without lab mode', async () => {
    await expect(safeFetch(`http://localhost:${port}/`, { allowedHostPatterns: ['localhost'], allowedPorts: [port] })).rejects.toMatchObject({
      code: 'ADDRESS_BLOCKED',
    });
  });

  it('fetches in lab mode and follows in-scope redirects', async () => {
    const res = await safeFetch(`http://localhost:${port}/redirect-in`, { allowedHostPatterns: ['localhost'], allowPrivateNetworks: true });
    expect(res.status).toBe(200);
    expect(res.redirects).toHaveLength(1);
    expect(res.url).toBe(`http://localhost:${port}/final`);
  });

  it('blocks redirects that escape scope', async () => {
    await expect(
      safeFetch(`http://localhost:${port}/redirect-out`, { allowedHostPatterns: ['localhost'], allowPrivateNetworks: true }),
    ).rejects.toMatchObject({ code: 'HOST_OUT_OF_SCOPE' });
  });

  it('truncates oversized bodies', async () => {
    const res = await safeFetch(`http://localhost:${port}/big`, { allowedHostPatterns: ['localhost'], allowPrivateNetworks: true }, { maxBytes: 1000 });
    expect(res.truncated).toBe(true);
    expect(res.body.length).toBe(1000);
  });

  it('returns 3xx responses directly without following when followRedirects is false', async () => {
    const res = await safeFetch(
      `http://localhost:${port}/redirect-out`,
      { allowedHostPatterns: ['localhost'], allowPrivateNetworks: true },
      { followRedirects: false, maxRedirects: 0 },
    );
    expect(res.status).toBe(302);
    expect(res.redirects).toHaveLength(0);
  });
});

describe('crypto helpers', () => {
  it('encrypts and authenticates secrets', () => {
    const box = new SecretBox(Buffer.alloc(32, 7).toString('base64'));
    const env = box.encrypt('JBSWY3DPEHPK3PXP', 'user-1');
    expect(box.decrypt(env, 'user-1')).toBe('JBSWY3DPEHPK3PXP');
    expect(() => box.decrypt(env, 'user-2')).toThrow();
    const tampered = env.slice(0, -2) + (env.endsWith('A') ? 'BB' : 'AA');
    expect(() => box.decrypt(tampered, 'user-1')).toThrow();
  });

  it('produces canonical JSON independent of key order', () => {
    expect(canonicalJson({ b: 1, a: [2, { d: 1, c: 2 }] })).toBe(canonicalJson({ a: [2, { c: 2, d: 1 }], b: 1 }));
  });
});

describe('redaction', () => {
  it('redacts PANs, bearer tokens and provider keys', () => {
    const s = redactString('card 4242 4242 4242 4242 auth Bearer abc.def key sk_test_51Habcdefghij order 1234567890123');
    expect(s).not.toContain('4242 4242');
    expect(s).toContain('[REDACTED-PAN]');
    expect(s).toContain('Bearer [REDACTED]');
    expect(s).not.toContain('sk_test_51H');
    expect(s).toContain('1234567890123'); // fails Luhn → not a PAN
  });

  it('keeps cookie attributes but drops values', () => {
    const h = redactHeaders({ 'set-cookie': ['sid=abc123; Secure; HttpOnly; SameSite=Lax'], authorization: 'Bearer x', 'content-type': 'text/html' });
    expect(h['set-cookie']).toEqual(['sid=[REDACTED]; Secure; HttpOnly; SameSite=Lax']);
    expect(h.authorization).toBe('[REDACTED]');
    expect(h['content-type']).toBe('text/html');
  });

  it('redacts sensitive object keys recursively', () => {
    expect(redactObject({ user: { password: 'x', name: 'n' }, apiKey: 'k' })).toEqual({ user: { password: '[REDACTED]', name: 'n' }, apiKey: '[REDACTED]' });
  });
});
