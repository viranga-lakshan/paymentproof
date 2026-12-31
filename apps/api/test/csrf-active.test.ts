import { describe, expect, it } from 'vitest';
import { runSafeCsrfAssessment } from '../src/modules/deep-scan-requests/csrf-active';
import { startLabSite } from './helpers';

describe('active CSRF token-binding verification', () => {
  it('confirms a static anti-CSRF token that never changes across independent page loads', async () => {
    const site = await startLabSite((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(
        '<html><body><form method="POST" action="/submit">' +
          '<input type="hidden" name="csrf_token" value="FIXED-STATIC-TOKEN-123">' +
          '<input type="text" name="comment">' +
          '</form></body></html>',
      );
    });
    try {
      const result = await runSafeCsrfAssessment(site.url, ['127.0.0.1']);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0]?.code).toBe('CSRF_TOKEN_STATIC_ACROSS_SESSIONS');
      expect(result.requestsSent).toBe(2);
    } finally {
      await site.close();
    }
  });

  it('flags a state-changing form with no anti-CSRF token field', async () => {
    const site = await startLabSite((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><body><form method="POST" action="/submit"><input type="text" name="comment"></form></body></html>');
    });
    try {
      const result = await runSafeCsrfAssessment(site.url, ['127.0.0.1']);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0]?.code).toBe('CSRF_TOKEN_MISSING_ON_FORM');
    } finally {
      await site.close();
    }
  });

  it('does not flag a token that varies across independent page loads', async () => {
    let calls = 0;
    const site = await startLabSite((_req, res) => {
      calls += 1;
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(
        '<html><body><form method="POST" action="/submit">' +
          `<input type="hidden" name="csrf_token" value="TOKEN-${calls}">` +
          '</form></body></html>',
      );
    });
    try {
      const result = await runSafeCsrfAssessment(site.url, ['127.0.0.1']);
      expect(result.findings).toHaveLength(0);
      expect(result.tested.some((t) => t.result === 'token_varies_or_form_changed')).toBe(true);
    } finally {
      await site.close();
    }
  });

  it('never submits the form (no POST request is ever sent)', async () => {
    let sawPost = false;
    const site = await startLabSite((req, res) => {
      if (req.method === 'POST') sawPost = true;
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><body><form method="POST" action="/submit"><input type="hidden" name="csrf_token" value="X"></form></body></html>');
    });
    try {
      await runSafeCsrfAssessment(site.url, ['127.0.0.1']);
      expect(sawPost).toBe(false);
    } finally {
      await site.close();
    }
  });
});
