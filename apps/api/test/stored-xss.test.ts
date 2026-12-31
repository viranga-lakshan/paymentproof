import { describe, expect, it } from 'vitest';
import { runStoredXssAssessment } from '../src/modules/deep-scan-requests/stored-xss';
import { startLabSite } from './helpers';

describe('stored XSS verification', () => {
  it('returns NOT_TESTED when submit/view/field are not all configured', async () => {
    const result = await runStoredXssAssessment({
      baseUrl: 'https://example.invalid',
      approvedScope: ['example.invalid'],
      submitPath: '/profile/update',
    });
    expect(result.requestsSent).toBe(0);
    expect(result.findings.some((f) => f.code === 'STORED_XSS_NOT_CONFIGURED')).toBe(true);
  });

  it('CONFIRMS persisted unescaped reflection on a vulnerable store-then-view flow', async () => {
    let stored = '';
    const site = await startLabSite(async (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (u.pathname === '/profile/update' && req.method === 'POST') {
        let raw = '';
        req.on('data', (c) => { raw += c; });
        req.on('end', () => {
          const params = new URLSearchParams(raw);
          stored = params.get('bio') ?? '';
          res.writeHead(200, { 'content-type': 'text/html' }).end('ok');
        });
        return;
      }
      if (u.pathname === '/profile' && req.method === 'GET') {
        // Vulnerable: reflects the stored value verbatim into HTML.
        res.writeHead(200, { 'content-type': 'text/html' }).end(`<html><body><div>${stored}</div></body></html>`);
        return;
      }
      res.writeHead(404).end();
    });
    try {
      const result = await runStoredXssAssessment({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        submitPath: '/profile/update',
        viewPath: '/profile',
        fieldName: 'bio',
      });
      const finding = result.findings.find((f) => f.code === 'STORED_XSS_PERSISTED_REFLECTION');
      expect(finding).toBeDefined();
      expect(finding?.classification).toBe('CONFIRMED');
      expect(result.requestsSent).toBe(2);
    } finally {
      await site.close();
    }
  });

  it('does NOT flag a store-then-view flow that HTML-escapes the stored value', async () => {
    let stored = '';
    const site = await startLabSite(async (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (u.pathname === '/profile/update' && req.method === 'POST') {
        let raw = '';
        req.on('data', (c) => { raw += c; });
        req.on('end', () => {
          const params = new URLSearchParams(raw);
          stored = (params.get('bio') ?? '').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
          res.writeHead(200, { 'content-type': 'text/html' }).end('ok');
        });
        return;
      }
      if (u.pathname === '/profile' && req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'text/html' }).end(`<html><body><div>${stored}</div></body></html>`);
        return;
      }
      res.writeHead(404).end();
    });
    try {
      const result = await runStoredXssAssessment({
        baseUrl: site.url,
        approvedScope: ['127.0.0.1'],
        submitPath: '/profile/update',
        viewPath: '/profile',
        fieldName: 'bio',
      });
      expect(result.findings.some((f) => f.code === 'STORED_XSS_PERSISTED_REFLECTION')).toBe(false);
    } finally {
      await site.close();
    }
  });

  it('refuses to write to a payment/checkout surface (guard hard-block)', async () => {
    await expect(
      runStoredXssAssessment({
        baseUrl: 'https://example.invalid',
        approvedScope: ['example.invalid'],
        submitPath: '/checkout/pay',
        viewPath: '/profile',
        fieldName: 'bio',
      }),
    ).rejects.toThrow(/ProductionSafetyGuard blocked/);
  });
});
