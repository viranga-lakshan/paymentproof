import { NetworkPolicyError, safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import type { ScanFinding, ScanModule } from './scan-modules';

/**
 * Non-destructive vulnerability "indicator" checks (API_SECURITY_ACTIVE) run
 * against a Target the user has authorized for DEEP testing. Every probe
 * here is a plain, read-only GET of a well-known path or the homepage itself
 * — never an injection payload, a credential attempt, a form submission, or
 * anything that writes or changes state on the target. This can surface
 * misconfiguration and exposure classes (secrets files left public, verbose
 * error pages, missing CSRF protection, directory listing) but never
 * confirms SQLi/XSS/IDOR by exploiting them — those remain "needs manual
 * review" signals for a human tester, exactly as the product spec asks
 * ("indicators", not exploitation).
 */

const SENSITIVE_PATHS = ['/.env', '/.git/config', '/.git/HEAD', '/config.php.bak', '/wp-config.php.bak', '/.aws/credentials', '/debug', '/phpinfo.php'];

async function probe(baseUrl: URL, path: string, policy: NetworkPolicy): Promise<{ path: string; status: number; snippet: string } | null> {
  try {
    const res = await safeFetch(new URL(path, baseUrl).toString(), policy, { timeoutMs: 6000, maxBytes: 8192, maxRedirects: 2 });
    return { path, status: res.status, snippet: res.body.toString('utf8').slice(0, 200) };
  } catch (e) {
    if (e instanceof NetworkPolicyError) throw e;
    return null;
  }
}

export async function activeIndicatorsModule(baseUrl: URL, homepageHtml: string, policy: NetworkPolicy): Promise<ScanModule> {
  const findings: ScanFinding[] = [];
  const exposed: string[] = [];

  for (const path of SENSITIVE_PATHS) {
    const result = await probe(baseUrl, path, policy);
    if (result && result.status === 200 && result.snippet.trim().length > 0) {
      exposed.push(path);
    }
  }
  if (exposed.length) {
    findings.push({
      code: 'SENSITIVE_FILE_EXPOSED',
      title: 'Sensitive file(s) publicly accessible',
      severity: 'CRITICAL',
      confidence: 'observed',
      description: `The following path(s) returned HTTP 200 with content: ${exposed.join(', ')}.`,
      recommendation: 'Remove these files from the public web root or block access to them at the web server/proxy level.',
      evidence: { paths: exposed },
    });
  }

  const hasForm = /<form\b[^>]*method\s*=\s*["']?post["']?[^>]*>/i.test(homepageHtml);
  const hasCsrfToken = /name=["'](?:csrf|_csrf|authenticity_token|csrf_token)["']/i.test(homepageHtml);
  if (hasForm && !hasCsrfToken) {
    findings.push({
      code: 'POSSIBLE_MISSING_CSRF_TOKEN',
      title: 'POST form without an apparent CSRF token',
      severity: 'MEDIUM',
      confidence: 'observed',
      description: 'A POST form was found on the homepage with no recognizable CSRF token field name. This is an indicator only — some frameworks set CSRF tokens via headers or cookies instead of a form field.',
      recommendation: 'Confirm CSRF protection exists for all state-changing requests (double-submit cookie, synchronizer token, or SameSite=Strict/Lax cookies plus origin checks).',
    });
  }

  const verboseErrorMarkers = [/stack trace/i, /at\s+[\w.$]+\s*\(.*:\d+:\d+\)/, /Warning:\s*\w+\(\)/, /Fatal error:/i, /System\.Exception/, /Traceback \(most recent call last\)/];
  if (verboseErrorMarkers.some((re) => re.test(homepageHtml))) {
    findings.push({
      code: 'VERBOSE_ERROR_DISCLOSURE',
      title: 'Verbose error/debug output on a public page',
      severity: 'MEDIUM',
      confidence: 'observed',
      description: 'The homepage response appears to contain a stack trace or framework debug output.',
      recommendation: 'Disable debug/verbose error output in production; return a generic error page instead.',
    });
  }

  const listing = await probe(baseUrl, '/images/', policy).catch(() => null);
  if (listing && listing.status === 200 && /index of \//i.test(listing.snippet)) {
    findings.push({
      code: 'DIRECTORY_LISTING_ENABLED',
      title: 'Directory listing appears enabled',
      severity: 'LOW',
      confidence: 'observed',
      description: 'A common static-asset directory returned an auto-generated directory index.',
      recommendation: 'Disable directory listing (autoindex) on the web server for all public paths.',
    });
  }

  return {
    module: 'active_indicators',
    summary: `${findings.length} indicator(s) found from ${SENSITIVE_PATHS.length + 2} non-destructive read-only probe(s)`,
    findings,
    data: { pathsProbed: SENSITIVE_PATHS.length + 2, exposedPaths: exposed },
  };
}
