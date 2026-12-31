import { describe, expect, it } from 'vitest';
import { runSafeInjectionProbesAssessment } from '../src/modules/deep-scan-requests/injection-probes';
import { startLabSite } from './helpers';

const HOMEPAGE = '<html><body><a href="/search?q=test">Search</a></body></html>';

describe('bounded template & command injection probes', () => {
  it('confirms SSTI when an arithmetic template expression is evaluated', async () => {
    const site = await startLabSite((req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1:8443');
      if (u.pathname === '/search') {
        const q = u.searchParams.get('q') ?? '';
        const evaluated = q
          .replace(/\{\{7\*7\}\}/g, '49')
          .replace(/\$\{7\*7\}/g, '49')
          .replace(/<%=\s*7\*7\s*%>/g, '49')
          .replace(/#\{7\*7\}/g, '49');
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end(`<html><body>Results for: ${evaluated}</body></html>`);
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(HOMEPAGE);
    });
    try {
      const result = await runSafeInjectionProbesAssessment(site.url, ['127.0.0.1']);
      expect(result.findings.some((f) => f.code === 'SSTI_EVALUATED')).toBe(true);
    } finally {
      await site.close();
    }
  });

  it('confirms command injection when an echoed marker is reflected without its shell syntax', async () => {
    const site = await startLabSite((req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1:8443');
      if (u.pathname === '/search') {
        const q = u.searchParams.get('q') ?? '';
        const executed = q
          .replace(/;echo\s+(\S+)/, '$1')
          .replace(/\|echo\s+(\S+)/, '$1')
          .replace(/\$\(echo\s+(\S+)\)/, '$1')
          .replace(/`echo\s+(\S+)`/, '$1');
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end(`<html><body>Results for: ${executed}</body></html>`);
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(HOMEPAGE);
    });
    try {
      const result = await runSafeInjectionProbesAssessment(site.url, ['127.0.0.1']);
      expect(result.findings.some((f) => f.code === 'CMDI_OUTPUT_REFLECTED')).toBe(true);
    } finally {
      await site.close();
    }
  });

  it('confirms command injection via a bounded two-second timing differential', async () => {
    const site = await startLabSite((req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1:8443');
      if (u.pathname === '/search') {
        const q = u.searchParams.get('q') ?? '';
        const delay = /sleep 2/.test(q) ? 2100 : 0;
        setTimeout(() => {
          res.writeHead(200, { 'content-type': 'text/html' });
          res.end(`<html><body>Results for: ${q}</body></html>`);
        }, delay);
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(HOMEPAGE);
    });
    try {
      const result = await runSafeInjectionProbesAssessment(site.url, ['127.0.0.1']);
      expect(result.findings.some((f) => f.code === 'CMDI_TIME_DIFFERENTIAL')).toBe(true);
    } finally {
      await site.close();
    }
  }, 30_000);

  it('does not flag a server that only reflects input unevaluated', async () => {
    const site = await startLabSite((req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1:8443');
      if (u.pathname === '/search') {
        const q = u.searchParams.get('q') ?? '';
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end(`<html><body>Results for: ${q}</body></html>`);
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(HOMEPAGE);
    });
    try {
      const result = await runSafeInjectionProbesAssessment(site.url, ['127.0.0.1']);
      expect(result.findings).toHaveLength(0);
    } finally {
      await site.close();
    }
  }, 30_000);
});
