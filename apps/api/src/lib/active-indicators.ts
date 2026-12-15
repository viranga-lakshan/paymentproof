import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import type { ScanFinding, ScanModule } from './scan-modules';

/**
 * Read-only public-surface indicators. Requests are limited to a small,
 * documented set of same-origin GET paths and never submit forms, credentials,
 * payloads, or state-changing requests. A 200 response alone is not treated
 * as proof that a sensitive file is exposed.
 */
const SENSITIVE_PATHS = ['/.env', '/.git/config', '/.git/HEAD', '/config.php.bak', '/wp-config.php.bak', '/.aws/credentials', '/debug', '/phpinfo.php'];
const DIRECTORY_PATHS = ['/images/', '/uploads/'];
const SECURITY_TXT_PATHS = ['/.well-known/security.txt', '/security.txt'];

async function probe(baseUrl: URL, path: string, policy: NetworkPolicy): Promise<{ path: string; status: number; contentType: string; snippet: string } | null> {
  try {
    const res = await safeFetch(new URL(path, baseUrl).toString(), policy, { timeoutMs: 6000, maxBytes: 8192, maxRedirects: 2, headers: { accept: 'text/plain,text/html,application/json,*/*' } });
    return { path, status: res.status, contentType: String(res.headers['content-type'] ?? ''), snippet: res.body.toString('utf8').slice(0, 2000) };
  } catch {
    // Any probe failure (timeout, redirect loop, blocked address, etc.) just means this
    // one optional path is inconclusive — it must never abort the whole scan.
    return null;
  }
}

export async function activeIndicatorsModule(baseUrl: URL, homepageHtml: string, policy: NetworkPolicy): Promise<ScanModule> {
  const findings: ScanFinding[] = [];
  const exposed: string[] = [];
  const pathsProbed: string[] = [];

  for (const path of SENSITIVE_PATHS) {
    pathsProbed.push(path);
    const result = await probe(baseUrl, path, policy);
    if (!result || result.status !== 200) continue;
    const body = result.snippet.trim();
    // Require file-specific signatures to avoid treating SPA fallback pages as leaked files.
    const looksSensitive =
      (path === '/.env' && /(?:^|\n)(?:APP_KEY|DB_PASSWORD|DATABASE_URL|AWS_SECRET_ACCESS_KEY|SECRET_KEY)=/i.test(body)) ||
      (path.startsWith('/.git/') && /(?:\[core\]|ref: refs\/|[0-9a-f]{40})/i.test(body)) ||
      (path.includes('credentials') && /(?:aws_access_key_id|aws_secret_access_key)\s*=/i.test(body)) ||
      (path.endsWith('.bak') && /(?:<\?php|DB_PASSWORD|database|password)/i.test(body)) ||
      (path === '/phpinfo.php' && /PHP Version|phpinfo\(\)/i.test(body)) ||
      (path === '/debug' && /(?:debug toolbar|environment:|stack trace)/i.test(body));
    if (looksSensitive) exposed.push(path);
  }
  if (exposed.length) {
    findings.push({
      code: 'SENSITIVE_FILE_EXPOSED',
      title: 'Sensitive file signature publicly accessible',
      severity: 'CRITICAL',
      confidence: 'observed',
      description: `Public responses at the following paths matched file-specific signatures: ${exposed.join(', ')}.`,
      recommendation: 'Remove sensitive files from the public web root, rotate any exposed credentials, and block access at the web server/proxy layer.',
      evidence: { paths: exposed },
    });
  }

  const hasPostForm = /<form\b(?=[^>]*\bmethod\s*=\s*["']?post)[^>]*>/i.test(homepageHtml);
  const hasCsrfToken = /name\s*=\s*["'](?:csrf|_csrf|authenticity_token|csrf_token|xsrf-token)["']/i.test(homepageHtml);
  if (hasPostForm && !hasCsrfToken) {
    findings.push({
      code: 'POSSIBLE_MISSING_CSRF_TOKEN',
      title: 'POST form without an apparent CSRF token',
      severity: 'MEDIUM',
      confidence: 'observed',
      description: 'A public POST form has no recognizable CSRF token field. Protection may instead be implemented with headers, cookies, or origin validation; this is not a confirmed CSRF vulnerability.',
      recommendation: 'Verify CSRF protection for every state-changing request using an appropriate token and/or robust origin validation and cookie settings.',
    });
  }

  const verboseErrorMarkers = [/stack trace/i, /at\s+[\w.$]+\s*\(.*:\d+:\d+\)/, /Warning:\s*\w+\(\)/i, /Fatal error:/i, /System\.Exception/, /Traceback \(most recent call last\)/];
  if (verboseErrorMarkers.some((re) => re.test(homepageHtml))) {
    findings.push({
      code: 'VERBOSE_ERROR_DISCLOSURE',
      title: 'Verbose error/debug output on a public page',
      severity: 'MEDIUM',
      confidence: 'observed',
      description: 'The homepage response appears to contain a stack trace or framework debug output.',
      recommendation: 'Disable debug/verbose error output in production and return a generic error page.',
    });
  }

  for (const path of DIRECTORY_PATHS) {
    pathsProbed.push(path);
    const result = await probe(baseUrl, path, policy);
    if (result?.status === 200 && /(?:^|<title>)\s*index of\s*\//i.test(result.snippet)) {
      findings.push({
        code: 'DIRECTORY_LISTING_ENABLED',
        title: 'Directory listing appears enabled',
        severity: 'LOW',
        confidence: 'observed',
        description: `The public directory ${path} returned an auto-generated index page.`,
        recommendation: 'Disable directory listing/autoindex for public directories unless intentionally required.',
        evidence: { path },
      });
    }
  }

  const securityTxt: Array<{ path: string; status: number; validFormat: boolean }> = [];
  for (const path of SECURITY_TXT_PATHS) {
    pathsProbed.push(path);
    const result = await probe(baseUrl, path, policy);
    const validFormat = Boolean(result?.status === 200 && /^(?:Contact|Expires|Canonical|Policy|Preferred-Languages):/im.test(result.snippet));
    securityTxt.push({ path, status: result?.status ?? 0, validFormat });
    if (validFormat) break;
  }
  if (!securityTxt.some((x) => x.validFormat)) {
    findings.push({
      code: 'SECURITY_TXT_NOT_FOUND',
      title: 'No valid security.txt file found at standard locations',
      severity: 'INFORMATIONAL',
      confidence: 'observed',
      description: 'Neither standard security.txt location returned a recognizable security.txt field. This is an informational coordination recommendation, not a vulnerability.',
      recommendation: 'Consider publishing /.well-known/security.txt with a security contact and vulnerability disclosure policy.',
      evidence: { checked: SECURITY_TXT_PATHS },
    });
  }

  return {
    module: 'active_indicators',
    summary: `${findings.length} public-surface indicator(s) found from ${pathsProbed.length} bounded read-only GET request(s)`,
    findings,
    data: { pathsProbed, exposedPaths: exposed, securityTxt },
  };
}
