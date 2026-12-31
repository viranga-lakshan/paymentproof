import { describe, expect, it } from 'vitest';
import { runSriCheck } from '../src/modules/deep-scan-requests/sri-check';
import { startLabSite } from './helpers';

describe('SRI (Subresource Integrity) check', () => {
  it('flags a cross-origin script with no integrity attribute', async () => {
    const site = await startLabSite((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><head><script src="https://cdn.example.com/lib.js"></script></head><body></body></html>');
    });
    try {
      const result = await runSriCheck(site.url, ['127.0.0.1']);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0]?.code).toBe('SRI_MISSING_ON_CROSS_ORIGIN_RESOURCE');
      expect(result.findings[0]?.evidence.url).toBe('https://cdn.example.com/lib.js');
    } finally {
      await site.close();
    }
  });

  it('does not flag a cross-origin script that has an integrity attribute', async () => {
    const site = await startLabSite((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><head><script src="https://cdn.example.com/lib.js" integrity="sha384-abc" crossorigin="anonymous"></script></head><body></body></html>');
    });
    try {
      const result = await runSriCheck(site.url, ['127.0.0.1']);
      expect(result.findings).toHaveLength(0);
    } finally {
      await site.close();
    }
  });

  it('does not flag a same-origin script', async () => {
    const site = await startLabSite((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><head><script src="/app.js"></script></head></html>');
    });
    try {
      const result = await runSriCheck(site.url, ['127.0.0.1']);
      expect(result.findings).toHaveLength(0);
    } finally {
      await site.close();
    }
  });

  it('flags a missing-integrity cross-origin stylesheet', async () => {
    const site = await startLabSite((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><head><link rel="stylesheet" href="https://cdn.example.com/style.css"></head></html>');
    });
    try {
      const result = await runSriCheck(site.url, ['127.0.0.1']);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0]?.evidence.tag).toBe('link');
    } finally {
      await site.close();
    }
  });
});
