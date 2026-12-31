import { describe, expect, it } from 'vitest';
import { runSubdomainEnum } from '../src/modules/deep-scan-requests/subdomain-enum';
import { startLabSite } from './helpers';

describe('passive subdomain enumeration (CT logs)', () => {
  it('collects unique in-scope subdomains from the crt.sh JSON response', async () => {
    const crt = await startLabSite((req, res) => {
      expect(req.url).toContain('q=%25.example.com');
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify([
        { name_value: 'api.example.com\nwww.example.com' },
        { common_name: '*.staging.example.com' },
        { name_value: 'example.com' },
        { name_value: 'unrelated.other.com' },
      ]));
    });
    try {
      const result = await runSubdomainEnum('example.com', crt.url);
      const finding = result.findings.find((f) => f.code === 'SUBDOMAIN_INVENTORY');
      expect(finding).toBeTruthy();
      const sample = String(finding?.evidence.sample ?? '');
      expect(sample).toMatch(/api\.example\.com/);
      expect(sample).toMatch(/staging\.example\.com/);
      expect(sample).not.toMatch(/other\.com/);
      // The bare apex itself must not be listed as a subdomain entry.
      const entries = sample.split(',').map((s) => s.trim());
      expect(entries).not.toContain('example.com');
    } finally {
      await crt.close();
    }
  });

  it('degrades gracefully to no findings when the CT lookup returns an error', async () => {
    const crt = await startLabSite((_req, res) => {
      res.writeHead(500).end('upstream error');
    });
    try {
      const result = await runSubdomainEnum('example.com', crt.url);
      expect(result.findings).toHaveLength(0);
      expect(result.module).toBe('subdomain_enum_safe');
    } finally {
      await crt.close();
    }
  });
});
