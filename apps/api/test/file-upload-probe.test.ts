import { describe, expect, it } from 'vitest';
import { runSafeFileUploadAssessment } from '../src/modules/deep-scan-requests/file-upload-probe';
import { startLabSite } from './helpers';

function readBody(req: import('node:http').IncomingMessage): Promise<string> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
  });
}

const HOMEPAGE_WITH_UPLOAD_FORM =
  '<html><body><form method="POST" action="/upload" enctype="multipart/form-data">' +
  '<input type="file" name="file"><input type="submit" value="Upload"></form></body></html>';

describe('non-destructive insecure file upload probe', () => {
  it('confirms acceptance when a double-extension upload is stored and served as-is', async () => {
    const site = await startLabSite(async (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1:8443');
      if (req.method === 'POST' && u.pathname === '/upload') {
        const body = await readBody(req);
        const filename = body.match(/filename="([^"]+)"/)?.[1] ?? 'unknown';
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end(`<html><body>Uploaded: <a href="/uploads/${filename}">view</a></body></html>`);
        return;
      }
      if (req.method === 'GET' && u.pathname.startsWith('/uploads/')) {
        res.writeHead(200, { 'content-type': 'application/octet-stream' });
        res.end('stored file bytes');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(HOMEPAGE_WITH_UPLOAD_FORM);
    });
    try {
      const result = await runSafeFileUploadAssessment(site.url, ['127.0.0.1']);
      expect(result.findings.some((f) => f.code === 'UPLOAD_DANGEROUS_EXTENSION_ACCEPTED')).toBe(true);
    } finally {
      await site.close();
    }
  });

  it('never sends content containing script tags or executable markers', async () => {
    const seenBodies: string[] = [];
    const site = await startLabSite(async (req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1:8443');
      if (req.method === 'POST' && u.pathname === '/upload') {
        const body = await readBody(req);
        seenBodies.push(body);
        res.writeHead(200, { 'content-type': 'text/html' });
        res.end('<html><body>Uploaded</body></html>');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(HOMEPAGE_WITH_UPLOAD_FORM);
    });
    try {
      await runSafeFileUploadAssessment(site.url, ['127.0.0.1']);
      expect(seenBodies).toHaveLength(1);
      expect(seenBodies[0]).not.toMatch(/<\?php|<%|<script/i);
    } finally {
      await site.close();
    }
  });

  it('does not flag an upload that the server rejects', async () => {
    const site = await startLabSite((req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1:8443');
      if (req.method === 'POST' && u.pathname === '/upload') {
        res.writeHead(415, { 'content-type': 'application/json' });
        res.end('{"error":"file type not allowed"}');
        return;
      }
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end(HOMEPAGE_WITH_UPLOAD_FORM);
    });
    try {
      const result = await runSafeFileUploadAssessment(site.url, ['127.0.0.1']);
      expect(result.findings).toHaveLength(0);
    } finally {
      await site.close();
    }
  });

  it('reports no eligible forms when there is no multipart upload form', async () => {
    const site = await startLabSite((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' });
      res.end('<html><body>No upload here</body></html>');
    });
    try {
      const result = await runSafeFileUploadAssessment(site.url, ['127.0.0.1']);
      expect(result.findings).toHaveLength(0);
      expect(result.testedParameters).toBe(0);
    } finally {
      await site.close();
    }
  });
});
