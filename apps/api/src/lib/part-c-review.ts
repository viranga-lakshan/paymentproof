import type { ScanFinding, ScanModule } from './scan-modules';

/**
 * Part C: advanced, non-destructive public-surface review.
 *
 * This module analyzes content already delivered to a normal browser. It does
 * not send exploit payloads, submit forms, authenticate, or mutate remote data.
 * Findings are indicators for manual review, not proof of exploitable flaws.
 */
export function partCReviewModule(
  html: string,
  pageUrl: URL,
  responseHeaders: Record<string, string | string[] | undefined> = {},
): ScanModule {
  const findings: ScanFinding[] = [];
  const scripts = [...html.matchAll(/<script\\b([^>]*)>([\\s\\S]*?)<\\/script>/gi)];
  const scriptSources = [...html.matchAll(/<script\\b[^>]*\\bsrc\\s*=\\s*["']([^"']+)["']/gi)]
    .map((m) => { try { return new URL(m[1], pageUrl).toString(); } catch { return ''; } })
    .filter(Boolean);
  const inlineJs = scripts.map((m) => m[2] ?? '').join('\\n');
  const inspectable = html + '\\n' + inlineJs;

  const add = (finding: ScanFinding) => findings.push(finding);

  if (/\\b(?:localStorage|sessionStorage)\\s*\\.\\s*setItem\\s*\\(\\s*["'][^"']*(?:token|jwt|access|refresh)[^"']*["']/i.test(inspectable) ||
      /localStorage\\s*\\[\\s*["'][^"']*(?:token|jwt)[^"']*["']\\s*\\]/i.test(inspectable)) {
    add({
      code: 'PART_C_TOKEN_BROWSER_STORAGE',
      title: 'Authentication token may be stored in browser storage',
      severity: 'MEDIUM',
      confidence: 'observed',
      description: 'Public page markup or inline JavaScript appears to store a token-like value in localStorage/sessionStorage. This can increase exposure if an XSS flaw exists; the scanner did not access any user token.',
      recommendation: 'Prefer secure, HttpOnly, SameSite cookies where appropriate; minimize token lifetime and protect the application against XSS.',
    });
  }

  if (/\\beval\\s*\\(|new\\s+Function\\s*\\(|document\\.write\\s*\\(/i.test(inlineJs)) {
    add({
      code: 'PART_C_DYNAMIC_CODE_EXECUTION',
      title: 'Dynamic JavaScript execution pattern detected',
      severity: 'LOW',
      confidence: 'observed',
      description: 'Inline JavaScript contains eval(), Function(), or document.write(). These patterns can increase injection risk depending on how data is handled; no code was executed by this scanner.',
      recommendation: 'Avoid dynamic code execution and document.write(); use safe DOM APIs and strict Content Security Policy.',
    });
  }

  if (/addEventListener\\s*\\(\\s*["']message["'][\\s\\S]{0,500}?postMessage|postMessage\\s*\\([\\s\\S]{0,300}?["']\\*["']/i.test(inspectable)) {
    add({
      code: 'PART_C_POSTMESSAGE_REVIEW',
      title: 'Cross-window messaging pattern needs origin validation review',
      severity: 'LOW',
      confidence: 'observed',
      description: 'A postMessage/message-event pattern was found in public markup or inline scripts. Static inspection cannot determine whether message origins and payloads are validated.',
      recommendation: 'Validate event.origin against an explicit allow-list, validate message schemas, and avoid wildcard target origins for sensitive messages.',
    });
  }

  const sourceMaps = [...html.matchAll(/(?:src|href)\\s*=\\s*["']([^"']+\\.map(?:\\?[^"']*)?)["']/gi)]
    .map((m) => m[1]);
  if (sourceMaps.length || /sourceMappingURL=([^\\s*]+)/i.test(inspectable)) {
    add({
      code: 'PART_C_SOURCE_MAP_REFERENCE',
      title: 'Public source-map reference detected',
      severity: 'LOW',
      confidence: 'observed',
      description: 'The public page references a JavaScript/CSS source map. A reference does not prove the map is publicly accessible or contains sensitive data.',
      recommendation: 'Ensure production source maps do not expose secrets or sensitive source; restrict access or disable public map publishing when not needed.',
      evidence: { references: sourceMaps.slice(0, 10) },
    });
  }

  const debugRoutes = [...inspectable.matchAll(/["'](\\/(?:api\\/)?(?:debug|debugger|internal|admin\\/debug|actuator|swagger|api-docs)(?:\\/[^"']*)?)["']/gi)]
    .map((m) => m[1]);
  if (debugRoutes.length) {
    add({
      code: 'PART_C_DEBUG_ROUTE_REFERENCE',
      title: 'Potential debug or API documentation route referenced',
      severity: 'INFORMATIONAL',
      confidence: 'observed',
      description: 'Public markup or inline scripts reference route names commonly associated with debug or API documentation endpoints. Their availability and access controls were not tested.',
      recommendation: 'Confirm debug interfaces and API documentation are intentionally public and protected appropriately.',
      evidence: { routes: [...new Set(debugRoutes)].slice(0, 10) },
    });
  }

  const headers = new Map(Object.entries(responseHeaders).map(([k, v]) => [k.toLowerCase(), Array.isArray(v) ? v.join(', ') : String(v ?? '')]));
  const csp = headers.get('content-security-policy') ?? '';
  if (!csp) {
    add({
      code: 'PART_C_CSP_MISSING',
      title: 'Content Security Policy header not observed',
      severity: 'LOW',
      confidence: 'observed',
      description: 'The homepage response did not include a Content-Security-Policy header. Other browser protections may still exist.',
      recommendation: 'Deploy a tested Content Security Policy, starting in report-only mode if needed, and avoid unsafe-inline/unsafe-eval where practical.',
    });
  }

  return {
    module: 'part_c_review',
    summary: `Advanced read-only review found ${findings.length} indicator(s); ${scriptSources.length} external script reference(s) observed`,
    findings,
    data: {
      externalScriptCount: scriptSources.length,
      externalScriptOrigins: [...new Set(scriptSources.map((s) => { try { return new URL(s).origin; } catch { return ''; } }).filter(Boolean))],
      sourceMapReferences: sourceMaps,
      debugRouteReferences: [...new Set(debugRoutes)],
      scope: 'Static public-content/header review only. No exploit payloads, form submissions, authentication, or state-changing requests.',
    },
  };
}
