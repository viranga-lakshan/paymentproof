import { describe, expect, it } from 'vitest';
import { runSafeSqlInjectionAssessment } from '../src/modules/deep-scan-requests/sql-injection';
import { startLabSite } from './helpers';

function readJson(req: import('node:http').IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => { try { resolve(JSON.parse(raw || '{}')); } catch { resolve({}); } });
  });
}

describe('SQL injection POST-body coverage', () => {
  it('detects an error-based SQLi on a configured POST query endpoint', async () => {
    const site = await startLabSite(async (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (u.pathname === '/' && req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'text/html' }).end('<html><body>home</body></html>');
        return;
      }
      if (u.pathname === '/api/search' && req.method === 'POST') {
        const body = await readJson(req);
        const q = String(body.q ?? '');
        // Vulnerable: unescaped quote triggers a leaked DB error.
        if (q.includes("'")) {
          res.writeHead(500, { 'content-type': 'text/plain' }).end('You have an error in your SQL syntax near "ppsqlprobe\'"');
        } else {
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ results: [] }));
        }
        return;
      }
      res.writeHead(404).end();
    });
    try {
      const result = await runSafeSqlInjectionAssessment(site.url, ['127.0.0.1'], {
        postPath: '/api/search',
        postField: 'q',
      });
      expect(result.findings.some((f) => f.code === 'SQLI_POST_ERROR_DISCLOSURE')).toBe(true);
      expect(result.testedParameters).toBeGreaterThanOrEqual(1);
    } finally {
      await site.close();
    }
  });

  it('does not run POST probes when no POST endpoint is configured', async () => {
    const site = await startLabSite(async (req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' }).end('<html><body>home</body></html>');
    });
    try {
      const result = await runSafeSqlInjectionAssessment(site.url, ['127.0.0.1']);
      expect(result.findings.some((f) => f.code.startsWith('SQLI_POST_'))).toBe(false);
    } finally {
      await site.close();
    }
  });

  it('is blocked by the guard when the POST path is a payment endpoint', async () => {
    const site = await startLabSite(async (req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' }).end('<html><body>home</body></html>');
    });
    try {
      const result = await runSafeSqlInjectionAssessment(site.url, ['127.0.0.1'], {
        postPath: '/checkout/pay',
        postField: 'q',
      });
      expect(result.findings.some((f) => f.code.startsWith('SQLI_POST_'))).toBe(false);
      expect(JSON.stringify(result.tested)).toMatch(/ProductionSafetyGuard blocked/);
    } finally {
      await site.close();
    }
  });
});
