import { describe, expect, it } from 'vitest';
import { runSafeOpenRedirectAssessment } from '../src/modules/deep-scan-requests/open-redirect-active';
import { startLabSite } from './helpers';

describe('active open redirect confirmation', () => {
  it('confirms an unvalidated redirect that echoes the canary destination unaltered', async () => {
    const site = await startLabSite((req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1:8443');
      if (u.pathname === '/go') {
        const target = u.searchParams.get('redirect') ?? '/';
        res.writeHead(302, { location: target });
        res.end();
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><body><a href="/go?redirect=/dashboard">Continue</a></body></html>');
    });
    try {
      const result = await runSafeOpenRedirectAssessment(site.url, ['127.0.0.1']);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0]?.code).toBe('OPEN_REDIRECT_CONFIRMED');
    } finally {
      await site.close();
    }
  });

  it('does not flag a redirect target that the server rewrites to its own fixed path', async () => {
    const site = await startLabSite((req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1:8443');
      if (u.pathname === '/go') {
        res.writeHead(302, { location: '/home' });
        res.end();
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><body><a href="/go?redirect=/dashboard">Continue</a></body></html>');
    });
    try {
      const result = await runSafeOpenRedirectAssessment(site.url, ['127.0.0.1']);
      expect(result.findings).toHaveLength(0);
      expect(result.tested.some((t) => t.result === 'redirected_but_target_rewritten')).toBe(true);
    } finally {
      await site.close();
    }
  });

  it('never connects to the attacker-controlled canary destination', async () => {
    const site = await startLabSite((req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1:8443');
      if (u.pathname === '/go') {
        const target = u.searchParams.get('redirect') ?? '/';
        expect(target).toContain('.invalid');
        res.writeHead(302, { location: target });
        res.end();
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><body><a href="/go?redirect=/dashboard">Continue</a></body></html>');
    });
    try {
      const result = await runSafeOpenRedirectAssessment(site.url, ['127.0.0.1']);
      expect(result.findings).toHaveLength(1);
    } finally {
      await site.close();
    }
  });
});
