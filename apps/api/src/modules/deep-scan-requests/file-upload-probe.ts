import { randomUUID } from 'node:crypto';
import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { isLabHostAllowed } from '../../lib/network';

type UploadFinding = {
  code: string;
  title: string;
  severity: 'HIGH' | 'MEDIUM' | 'LOW';
  confidence: 'HIGH' | 'MEDIUM';
  description: string;
  recommendation: string;
  evidence: Record<string, string | number | boolean>;
};

type DiscoveredUploadForm = { action: string; method: string; fileFieldName: string; otherFieldNames: string[] };

const MAX_FORMS = 2;

function extractUploadForms(html: string, baseUrl: URL): DiscoveredUploadForm[] {
  const forms: DiscoveredUploadForm[] = [];
  for (const match of html.matchAll(/<form\b([^>]*)>([\s\S]{0,6000}?)<\/form>/gi)) {
    const attrs = match[1] ?? '';
    const body = match[2] ?? '';
    if (!/multipart\/form-data/i.test(attrs)) continue;
    const method = (attrs.match(/\bmethod\s*=\s*["']([A-Za-z]+)["']/i)?.[1] ?? 'POST').toUpperCase();
    const action = attrs.match(/\baction\s*=\s*["']([^"']*)["']/i)?.[1] ?? '';
    let resolved: URL;
    try {
      resolved = new URL(action || '.', baseUrl);
    } catch {
      continue;
    }
    if (resolved.origin !== baseUrl.origin) continue;
    let fileFieldName: string | null = null;
    const otherFieldNames: string[] = [];
    for (const input of body.matchAll(/<input\b([^>]*)>/gi)) {
      const inputAttrs = input[1] ?? '';
      const name = inputAttrs.match(/\bname\s*=\s*["']([^"']+)["']/i)?.[1];
      if (!name) continue;
      const type = (inputAttrs.match(/\btype\s*=\s*["']([^"']+)["']/i)?.[1] ?? 'text').toLowerCase();
      if (type === 'file' && !fileFieldName) fileFieldName = name;
      else if (type !== 'submit' && type !== 'button' && type !== 'reset') otherFieldNames.push(name);
    }
    if (!fileFieldName) continue;
    forms.push({ action: resolved.pathname, method, fileFieldName, otherFieldNames: otherFieldNames.slice(0, 8) });
    if (forms.length >= MAX_FORMS) break;
  }
  return forms;
}

function buildMultipartBody(
  boundary: string,
  textFields: Array<{ name: string; value: string }>,
  file: { name: string; filename: string; contentType: string; content: string },
): Buffer {
  const parts: Buffer[] = [];
  for (const field of textFields) {
    parts.push(Buffer.from(
      `--${boundary}\r\nContent-Disposition: form-data; name="${field.name}"\r\n\r\n${field.value}\r\n`,
      'utf8',
    ));
  }
  parts.push(Buffer.from(
    `--${boundary}\r\nContent-Disposition: form-data; name="${file.name}"; filename="${file.filename}"\r\nContent-Type: ${file.contentType}\r\n\r\n${file.content}\r\n`,
    'utf8',
  ));
  parts.push(Buffer.from(`--${boundary}--\r\n`, 'utf8'));
  return Buffer.concat(parts);
}

/**
 * Non-destructive insecure-file-upload verification. The uploaded "payload"
 * is always plain ASCII text containing no script tags, no `<?php`/`<%`
 * markers and no executable byte sequence of any kind — only its filename
 * carries a double extension (e.g. `.php.jpg`) and its declared MIME type is
 * mismatched from its real content. Even if a server were misconfigured to
 * execute it as a script, there is nothing in the content for an interpreter
 * to act on; the check only proves acceptance/exposure, never execution.
 */
export async function runSafeFileUploadAssessment(targetUrl: string, approvedScope: string[]) {
  const policy: NetworkPolicy = { allowedHostPatterns: approvedScope, allowPrivateNetworks: isLabHostAllowed(new URL(targetUrl).hostname) };
  const seed = await safeFetch(targetUrl, policy, {
    method: 'GET', timeoutMs: 8_000, maxBytes: 512 * 1024, maxRedirects: 3,
    headers: { accept: 'text/html,*/*' },
  });
  const seedUrl = new URL(seed.url);
  const html = seed.body.toString('utf8');
  const forms = extractUploadForms(html, seedUrl);

  const findings: UploadFinding[] = [];
  const tested: Array<Record<string, string | number>> = [];
  let requestsSent = 1;
  let testedForms = 0;

  for (const form of forms) {
    testedForms += 1;
    const marker = `ppupload_${randomUUID().replaceAll('-', '').slice(0, 10)}`;
    const boundary = `PPBOUNDARY${randomUUID().replaceAll('-', '')}`;
    const inertContent = `PP_UPLOAD_CANARY ${marker} - benign authorized security assessment test file. Contains no executable code of any kind.`;
    const filename = `${marker}.php.jpg`;
    const body = buildMultipartBody(
      boundary,
      form.otherFieldNames.map((name) => ({ name, value: '' })),
      { name: form.fileFieldName, filename, contentType: 'image/jpeg', content: inertContent },
    );
    const uploadUrl = new URL(form.action, seedUrl).toString();
    try {
      const response = await safeFetch(uploadUrl, policy, {
        method: 'POST',
        timeoutMs: 8_000,
        maxBytes: 64 * 1024,
        maxRedirects: 3,
        headers: { 'content-type': `multipart/form-data; boundary=${boundary}` },
        body,
      });
      requestsSent += 1;
      const responseBody = response.body.toString('utf8');
      const accepted = response.status >= 200 && response.status < 400;
      if (!accepted) {
        tested.push({ action: form.action, result: 'upload_rejected', status: response.status });
        continue;
      }

      let servedUrl: URL | null = null;
      const hrefMatch = responseBody.match(new RegExp(`(?:href|src)\\s*=\\s*["']([^"']*${marker}[^"']*)["']`, 'i'));
      if (hrefMatch?.[1]) {
        try { servedUrl = new URL(hrefMatch[1], seedUrl); } catch { servedUrl = null; }
      } else if (response.headers.location) {
        try { servedUrl = new URL(response.headers.location, seedUrl); } catch { servedUrl = null; }
      }

      if (servedUrl && servedUrl.origin === seedUrl.origin) {
        const fetched = await safeFetch(servedUrl.toString(), policy, { method: 'GET', timeoutMs: 6_000, maxBytes: 16 * 1024, maxRedirects: 2 }).catch(() => null);
        requestsSent += 1;
        const storedNameKeptDangerousExtension = /\.php(?:\.|$)/i.test(servedUrl.pathname);
        if (fetched && fetched.status === 200 && storedNameKeptDangerousExtension) {
          findings.push({
            code: 'UPLOAD_DANGEROUS_EXTENSION_ACCEPTED',
            title: 'Upload accepted a double-extension filename and the file is web-accessible',
            severity: 'HIGH',
            confidence: 'MEDIUM',
            description: `A file uploaded with the double extension "${filename}" and a mismatched declared content type (image/jpeg on non-image content) was accepted and is reachable at ${servedUrl.pathname}. The uploaded content itself is inert text with no executable code, so this proves acceptance and web-exposure, not code execution.`,
            recommendation: 'Validate uploads by server-side content inspection (not filename/declared MIME type alone), store uploads outside the web root or with execution disabled, strip/normalize extensions, and serve user uploads from a separate origin with a restrictive Content-Disposition/Content-Type.',
            evidence: { action: form.action, servedPath: servedUrl.pathname, declaredContentType: 'image/jpeg' },
          });
        } else {
          tested.push({ action: form.action, result: 'upload_accepted_but_not_confirmed_accessible', status: response.status });
        }
      } else {
        findings.push({
          code: 'UPLOAD_CONTENT_TYPE_NOT_VALIDATED',
          title: 'Upload accepted a double-extension filename with a mismatched content type',
          severity: 'MEDIUM',
          confidence: 'MEDIUM',
          description: `The upload endpoint ${form.action} accepted a file named "${filename}" declared as image/jpeg despite having non-image content and a dangerous secondary extension, with HTTP ${response.status}. This assessment could not locate the stored file's public URL to confirm accessibility.`,
          recommendation: 'Validate uploaded file content server-side (magic bytes/real parsing), reject dangerous extensions regardless of position in the filename, and confirm where accepted files are stored and whether they are web-accessible or executable.',
          evidence: { action: form.action, status: response.status },
        });
      }
    } catch {
      tested.push({ action: form.action, error: 'Probe blocked, timed out, or endpoint unavailable' });
    }
  }

  return {
    module: 'file_upload_probe_safe',
    summary: testedForms
      ? `Non-destructive file-upload acceptance checks completed on ${testedForms} discovered upload form(s)`
      : 'No same-origin multipart file-upload forms were discovered',
    scopeNote: 'The uploaded "file" is always plain, inert ASCII text with no script/markup content, regardless of its declared filename extension or MIME type — this check proves acceptance and exposure only, never code execution.',
    testedParameters: testedForms,
    requestsSent,
    tested,
    findings,
  };
}
