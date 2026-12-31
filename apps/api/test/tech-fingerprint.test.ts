import { describe, expect, it } from 'vitest';
import { runTechFingerprint } from '../src/modules/deep-scan-requests/tech-fingerprint';
import { startLabSite } from './helpers';

describe('passive technology fingerprinting', () => {
  it('fingerprints the stack from headers and flags a disclosed version banner', async () => {
    const site = await startLabSite((_req, res) => {
      res.writeHead(200, {
        'content-type': 'text/html',
        server: 'nginx/1.18.0',
        'x-powered-by': 'PHP/8.1.2',
        'set-cookie': 'PHPSESSID=abc123; Path=/',
      });
      res.end('<html><head><meta name="generator" content="WordPress 6.4"></head><body><link href="/wp-content/themes/x/style.css"></body></html>');
    });
    try {
      const result = await runTechFingerprint(site.url, ['127.0.0.1']);
      const codes = result.findings.map((f) => f.code);
      expect(codes).toContain('TECH_STACK_FINGERPRINT');
      expect(codes).toContain('VERSION_BANNER_DISCLOSED');
      const stack = result.findings.find((f) => f.code === 'TECH_STACK_FINGERPRINT');
      const techs = String(stack?.evidence.technologies ?? '');
      expect(techs).toMatch(/PHP/);
      expect(techs).toMatch(/WordPress/);
      const banner = result.findings.find((f) => f.code === 'VERSION_BANNER_DISCLOSED');
      expect(String(banner?.evidence.banners ?? '')).toMatch(/nginx\/1\.18\.0/);
    } finally {
      await site.close();
    }
  });

  it('emits no version-banner finding when headers disclose no version', async () => {
    const site = await startLabSite((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html', server: 'cloudflare' });
      res.end('<html><body>plain</body></html>');
    });
    try {
      const result = await runTechFingerprint(site.url, ['127.0.0.1']);
      expect(result.findings.some((f) => f.code === 'VERSION_BANNER_DISCLOSED')).toBe(false);
    } finally {
      await site.close();
    }
  });
});
