import { describe, expect, it } from 'vitest';
import { runPasswordResetChecks } from '../src/modules/deep-scan-requests/password-reset-checks';
import { startLabSite } from './helpers';

describe('password-reset flow checks', () => {
  it('always reports reset-token replay as NOT_TESTED without sending any completion request', async () => {
    const result = await runPasswordResetChecks({
      baseUrl: 'https://example.invalid',
      approvedScope: ['example.invalid'],
      passwordResetRequestPath: '/auth/forgot-password',
      accountAEmail: undefined,
    });
    expect(result.requestsSent).toBe(0);
    const replay = result.findings.find((f) => f.code === 'PASSWORD_RESET_REPLAY_NOT_TESTED');
    expect(replay?.classification).toBe('NOT_TESTED');
  });

  it('confirms user enumeration when the response differs for a known vs nonexistent account', async () => {
    const site = await startLabSite(async (req, res) => {
      let raw = '';
      req.on('data', (c) => { raw += c; });
      req.on('end', () => {
        const body = JSON.parse(raw || '{}');
        if (body.email === 'account-a@example.com') {
          res.writeHead(200, { 'content-type': 'application/json' }).end('{"message":"Reset email sent"}');
        } else {
          res.writeHead(404, { 'content-type': 'application/json' }).end('{"error":"No account found with that email"}');
        }
      });
    });
    try {
      const result = await runPasswordResetChecks({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        passwordResetRequestPath: '/auth/forgot-password',
        accountAEmail: 'account-a@example.com',
      });
      const enumFinding = result.findings.find((f) => f.code === 'PASSWORD_RESET_USER_ENUMERATION');
      expect(enumFinding).toBeDefined();
      expect(enumFinding?.classification).toBe('CONFIRMED');
    } finally {
      await site.close();
    }
  });

  it('does not flag enumeration when the response is identical regardless of account existence', async () => {
    const site = await startLabSite((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' }).end('{"message":"If that account exists, a reset email was sent"}');
    });
    try {
      const result = await runPasswordResetChecks({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        passwordResetRequestPath: '/auth/forgot-password',
        accountAEmail: 'account-a@example.com',
      });
      expect(result.findings.some((f) => f.code === 'PASSWORD_RESET_USER_ENUMERATION')).toBe(false);
      expect(result.findings.some((f) => f.code === 'PASSWORD_RESET_NO_ENUMERATION_OBSERVED')).toBe(true);
    } finally {
      await site.close();
    }
  });

  it('confirms host-header injection when the response reflects a spoofed Host header', async () => {
    const site = await startLabSite((req, res) => {
      const host = req.headers.host ?? '';
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ message: `Reset link: https://${host}/reset?token=abc` }));
    });
    try {
      const result = await runPasswordResetChecks({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        passwordResetRequestPath: '/auth/forgot-password',
        accountAEmail: 'account-a@example.com',
      });
      const hostFinding = result.findings.find((f) => f.code === 'PASSWORD_RESET_HOST_HEADER_INJECTION');
      expect(hostFinding).toBeDefined();
      expect(hostFinding?.classification).toBe('CONFIRMED');
    } finally {
      await site.close();
    }
  });

  it('flags a short, sequential, API-exposed reset token as weak', async () => {
    let counter = 100000;
    const site = await startLabSite((req, res) => {
      counter += 1;
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ message: 'sent', token: String(counter) }));
    });
    try {
      const result = await runPasswordResetChecks({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        passwordResetRequestPath: '/auth/forgot-password',
        accountAEmail: 'account-a@example.com',
      });
      const tokenFinding = result.findings.find((f) => f.code === 'PASSWORD_RESET_TOKEN_WEAK_FORMAT');
      expect(tokenFinding).toBeDefined();
      expect(tokenFinding?.classification).toBe('POTENTIAL');
    } finally {
      await site.close();
    }
  });
});
