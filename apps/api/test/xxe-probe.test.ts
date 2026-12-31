import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { runSafeXxeAssessment } from '../src/modules/deep-scan-requests/xxe-probe';
import { createSsrfCallbackApp } from '../src/modules/ssrf-callback/routes';
import { createApprovedScanRequest, signupWithOrg, startLabSite } from './helpers';

function readBody(req: import('node:http').IncomingMessage): Promise<string> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
  });
}

describe('out-of-band XXE verification', () => {
  it('confirms XXE_OOB_CONFIRMED when the target resolves the external entity', async () => {
    const owner = await signupWithOrg('XXE Confirmed Org');
    const sinkApp = createSsrfCallbackApp();
    let capturedToken = '';

    const site = await startLabSite(async (req, res) => {
      if (req.method === 'POST') {
        const body = await readBody(req);
        const match = body.match(/SYSTEM\s+"([^"]+)"/);
        if (match?.[1]) {
          const parts = match[1].split('/');
          capturedToken = parts[parts.length - 1] ?? '';
          // Simulate the vulnerable XML parser actually resolving the entity.
          await request(sinkApp).get(`/api/v1/ssrf-callback/${capturedToken}`).expect(204);
        }
        res.writeHead(200, { 'content-type': 'text/xml' });
        res.end('<ok/>');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><body>home</body></html>');
    });

    try {
      const reqRecord = await createApprovedScanRequest(owner, {
        websiteUrl: site.url,
        approvedModules: ['XXE_PROBE_SAFE'],
      });
      const result = await runSafeXxeAssessment(
        site.url,
        ['127.0.0.1'],
        'https://local-tunnel.trycloudflare.com/api/v1/ssrf-callback',
        owner.orgId!,
        reqRecord.id,
      );
      expect(result.callbackReceived).toBe(true);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0]?.code).toBe('XXE_OOB_CONFIRMED');
      expect(JSON.stringify(result)).not.toContain(capturedToken);
    } finally {
      await site.close();
    }
  });

  it('reports NOT_VERIFIED when the target ignores the external entity', async () => {
    const owner = await signupWithOrg('XXE Not Verified Org');
    const site = await startLabSite((req, res) => {
      if (req.method === 'POST') {
        res.writeHead(415, { 'content-type': 'application/json' });
        res.end('{"error":"unsupported content type"}');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><body>home</body></html>');
    });

    try {
      const reqRecord = await createApprovedScanRequest(owner, {
        websiteUrl: site.url,
        approvedModules: ['XXE_PROBE_SAFE'],
      });
      const result = await runSafeXxeAssessment(
        site.url,
        ['127.0.0.1'],
        'https://local-tunnel.trycloudflare.com/api/v1/ssrf-callback',
        owner.orgId!,
        reqRecord.id,
      );
      expect(result.callbackReceived).toBe(false);
      expect(result.findings).toHaveLength(0);
    } finally {
      await site.close();
    }
  });
});
