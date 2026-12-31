import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { isLabHostAllowed } from '../../lib/network';
import { assertSafeProductionRequest, buildAuthHeadersForIdentity } from './production-safety-guard';
import { resolveApprovedApiUrl, redactedPath } from './api-authz-live';
import type { ApiAuthzStoredConfig } from './website-config';

type SqlFinding = {
  code: string;
  title: string;
  severity: 'HIGH' | 'MEDIUM' | 'LOW';
  confidence: 'HIGH' | 'MEDIUM';
  description: string;
  recommendation: string;
  evidence: Record<string, string | number | boolean>;
};
type ProbeObservation = { status: number; bytes: number; durationMs: number; sqlError: boolean };
const SQL_ERROR = /SQL syntax|SQLSTATE|unterminated quoted string|syntax error at or near|mysql_fetch|mysqli?_|ODBC SQL|ORA-\d{4,5}|PostgreSQL.*ERROR|SQLite.*error|Microsoft SQL Server.*error/i;
const SENSITIVE_PARAM = /^(token|access_token|refresh_token|auth|authorization|password|passwd|secret|api[_-]?key|key|signature|sig|session|sessionid|csrf|nonce|code)$/i;
const MAX_CANDIDATES = 5;
const MAX_BODY_BYTES = 256 * 1024;

function redactedUrl(input: URL): string {
  const u = new URL(input);
  for (const key of u.searchParams.keys()) u.searchParams.set(key, '[REDACTED]');
  return u.toString();
}
function buildProbe(source: URL, key: string, value: string): URL {
  const u = new URL(source);
  u.searchParams.set(key, value);
  return u;
}
async function observe(url: URL, policy: NetworkPolicy): Promise<ProbeObservation> {
  const response = await safeFetch(url.toString(), policy, {
    method: 'GET', timeoutMs: 5_000, maxBytes: MAX_BODY_BYTES, maxRedirects: 2,
    headers: { accept: 'text/html,application/json;q=0.9,*/*;q=0.5' },
  });
  const body = response.body.toString('utf8');
  return { status: response.status, bytes: response.body.length, durationMs: response.durationMs, sqlError: SQL_ERROR.test(body) };
}

async function observePostJson(
  url: URL,
  policy: NetworkPolicy,
  field: string,
  value: string,
  authHeaders: Record<string, string>,
): Promise<ProbeObservation> {
  assertSafeProductionRequest(url.pathname + url.search, 'POST', { purpose: 'sqli_post_probe' });
  const response = await safeFetch(url.toString(), policy, {
    method: 'POST',
    timeoutMs: 5_000,
    maxBytes: MAX_BODY_BYTES,
    maxRedirects: 0,
    followRedirects: false,
    headers: { 'content-type': 'application/json', accept: 'application/json,text/html;q=0.9,*/*;q=0.5', ...authHeaders },
    body: JSON.stringify({ [field]: value }),
  });
  const body = response.body.toString('utf8');
  return { status: response.status, bytes: response.body.length, durationMs: response.durationMs, sqlError: SQL_ERROR.test(body) };
}

/**
 * Bounded POST-body SQL injection coverage. Unlike the GET path, this never
 * auto-submits discovered forms (that risks real side effects); it only ever
 * targets an admin-confirmed safe query/search endpoint (sqlInjectionPostPath)
 * routed through ProductionSafetyGuard's 'sqli_post_probe' purpose, which
 * hard-blocks payment/order/account-destroying paths. Same error/boolean/time
 * techniques as the GET path, bounded to one field.
 */
async function runPostBodySqlInjection(
  base: URL,
  policy: NetworkPolicy,
  approvedScope: string[],
  postPath: string,
  field: string,
  authConfig: ApiAuthzStoredConfig | null | undefined,
): Promise<{ findings: SqlFinding[]; tested: Array<Record<string, string | number>>; requestsSent: number; parametersTested: number }> {
  const findings: SqlFinding[] = [];
  const tested: Array<Record<string, string | number>> = [];
  let requestsSent = 0;
  const target = resolveApprovedApiUrl(base, postPath, approvedScope);
  const authHeaders = authConfig ? buildAuthHeadersForIdentity(authConfig, 'A') : {};
  const redacted = redactedPath(postPath);
  const seedValue = 'ppsqlprobe';
  try {
    const baseline = await observePostJson(target, policy, field, seedValue, authHeaders); requestsSent += 1;
    const errorProbe = await observePostJson(target, policy, field, seedValue + "'", authHeaders); requestsSent += 1;
    if (errorProbe.sqlError) {
      findings.push({
        code: 'SQLI_POST_ERROR_DISCLOSURE', title: 'SQL error details exposed by a POST body parameter',
        severity: 'HIGH', confidence: 'HIGH',
        description: 'A bounded quote probe in a POST JSON body caused a database-specific error signature to appear in the response. Strong evidence the field reaches a SQL query without safe parameterization.',
        recommendation: 'Use parameterized queries/prepared statements for this input, validate expected data types, and return generic error responses.',
        evidence: { path: redacted, field, baselineStatus: baseline.status, probeStatus: errorProbe.status, responseBytes: errorProbe.bytes },
      });
    }
    const trueProbe = await observePostJson(target, policy, field, seedValue + "' AND '1'='1'-- ", authHeaders); requestsSent += 1;
    const falseProbe = await observePostJson(target, policy, field, seedValue + "' AND '1'='2'-- ", authHeaders); requestsSent += 1;
    const lengthDelta = Math.abs(trueProbe.bytes - falseProbe.bytes);
    if (!errorProbe.sqlError && (trueProbe.status !== falseProbe.status || lengthDelta >= Math.max(120, Math.round(Math.max(trueProbe.bytes, falseProbe.bytes) * 0.2)))) {
      findings.push({
        code: 'SQLI_POST_BOOLEAN_DIFFERENTIAL', title: 'POST body parameter produced a boolean-response differential',
        severity: 'HIGH', confidence: 'MEDIUM',
        description: 'True/false SQL-style conditions in a POST JSON body produced materially different response metadata. An indicator requiring manual confirmation.',
        recommendation: 'Trace this field to its database query and use parameterized statements. Confirm with a code review or dedicated staging test.',
        evidence: { path: redacted, field, trueStatus: trueProbe.status, falseStatus: falseProbe.status, trueBytes: trueProbe.bytes, falseBytes: falseProbe.bytes },
      });
    }
    for (const [dialect, payload] of [
      ['mysql', seedValue + "' AND SLEEP(2)-- "],
      ['postgresql', seedValue + "' AND (SELECT pg_sleep(2)) IS NULL-- "],
    ] as const) {
      const timed = await observePostJson(target, policy, field, payload, authHeaders); requestsSent += 1;
      if (timed.durationMs >= baseline.durationMs + 1_700) {
        findings.push({
          code: 'SQLI_POST_TIME_DIFFERENTIAL', title: 'POST body parameter produced a database-delay response',
          severity: 'HIGH', confidence: 'MEDIUM',
          description: 'A bounded two-second database-delay probe in a POST JSON body was materially slower than the baseline. Requires manual confirmation (network/application variance can cause false positives).',
          recommendation: 'Use parameterized queries and verify the suspected code path in staging; review query execution and database logs.',
          evidence: { path: redacted, field, dialect, baselineMs: baseline.durationMs, probeMs: timed.durationMs },
        });
      }
    }
    tested.push({ path: redacted, field, baselineStatus: baseline.status, baselineMs: baseline.durationMs });
  } catch (err) {
    tested.push({ path: redacted, field, error: err instanceof Error ? err.message.slice(0, 200) : 'POST probe blocked, timed out, or endpoint unavailable' });
  }
  return { findings, tested, requestsSent, parametersTested: 1 };
}

/**
 * Bounded, non-destructive SQL injection verification for a manually approved
 * host scope. It sends GET requests to already-discovered query parameters,
 * skips credential-like parameters, caps candidates and response sizes, and
 * records metadata only (never response bodies or returned database rows). When
 * an admin-confirmed safe query/search POST endpoint is configured, it also runs
 * the same error/boolean/time techniques against one POST body field (guard-gated).
 */
export async function runSafeSqlInjectionAssessment(
  targetUrl: string,
  approvedScope: string[],
  options: { postPath?: string; postField?: string; authConfig?: ApiAuthzStoredConfig | null } = {},
) {
  const policy: NetworkPolicy = { allowedHostPatterns: approvedScope, allowPrivateNetworks: isLabHostAllowed(new URL(targetUrl).hostname) };
  const seed = await safeFetch(targetUrl, policy, {
    method: 'GET', timeoutMs: 8_000, maxBytes: 512 * 1024, maxRedirects: 3,
    headers: { accept: 'text/html,*/*' },
  });
  const seedUrl = new URL(seed.url);
  const html = seed.body.toString('utf8');
  const candidates = new Map<string, URL>();
  if (seedUrl.searchParams.size > 0) candidates.set(seedUrl.toString(), seedUrl);
  for (const match of html.matchAll(/(?:href|action)\s*=\s*["']([^"'#]+)["']/gi)) {
    if (candidates.size >= MAX_CANDIDATES * 2) break;
    try {
      const u = new URL(match[1]!, seedUrl);
      if (u.origin === seedUrl.origin && u.searchParams.size > 0) candidates.set(u.toString(), u);
    } catch { /* Ignore malformed links. */ }
  }

  const findings: SqlFinding[] = [];
  const tested: Array<Record<string, string | number>> = [];
  let requestsSent = 1;
  let parametersTested = 0;

  for (const candidate of [...candidates.values()].slice(0, MAX_CANDIDATES)) {
    for (const [key, original] of candidate.searchParams.entries()) {
      if (parametersTested >= MAX_CANDIDATES || SENSITIVE_PARAM.test(key)) continue;
      parametersTested += 1;
      const baseUrl = redactedUrl(candidate);
      try {
        const baseline = await observe(candidate, policy); requestsSent += 1;
        const errorProbe = await observe(buildProbe(candidate, key, original + "'"), policy); requestsSent += 1;
        if (errorProbe.sqlError) {
          findings.push({
            code: 'SQLI_ERROR_DISCLOSURE', title: 'SQL error details exposed by an input parameter',
            severity: 'HIGH', confidence: 'HIGH',
            description: 'A bounded quote probe caused a database-specific error signature to appear in the HTTP response. This is strong evidence that input may reach a SQL query without safe parameterization.',
            recommendation: 'Use parameterized queries/prepared statements for this input, validate expected data types, and return generic error responses. Review server logs privately for the full exception.',
            evidence: { url: baseUrl, parameter: key, baselineStatus: baseline.status, probeStatus: errorProbe.status, responseBytes: errorProbe.bytes },
          });
        }

        const trueProbe = await observe(buildProbe(candidate, key, original + "' AND '1'='1'-- "), policy); requestsSent += 1;
        const falseProbe = await observe(buildProbe(candidate, key, original + "' AND '1'='2'-- "), policy); requestsSent += 1;
        const lengthDelta = Math.abs(trueProbe.bytes - falseProbe.bytes);
        if (!errorProbe.sqlError && (trueProbe.status !== falseProbe.status || lengthDelta >= Math.max(120, Math.round(Math.max(trueProbe.bytes, falseProbe.bytes) * 0.2)))) {
          findings.push({
            code: 'SQLI_BOOLEAN_DIFFERENTIAL', title: 'Input produced a boolean-response differential',
            severity: 'HIGH', confidence: 'MEDIUM',
            description: 'True/false SQL-style conditions produced materially different response metadata. This is an indicator requiring manual confirmation; application logic and caching can also cause response differences.',
            recommendation: 'Trace this parameter to its database query and use parameterized statements. Confirm with a code review or a dedicated staging test before treating this as a confirmed vulnerability.',
            evidence: { url: baseUrl, parameter: key, trueStatus: trueProbe.status, falseStatus: falseProbe.status, trueBytes: trueProbe.bytes, falseBytes: falseProbe.bytes },
          });
        }

        // Two-second delay probes are deliberately bounded and are only run
        // after the same host/scope has passed the manual review gate.
        for (const [dialect, payload] of [
          ['mysql', original + "' AND SLEEP(2)-- "],
          ['postgresql', original + "' AND (SELECT pg_sleep(2)) IS NULL-- "],
        ] as const) {
          const timed = await observe(buildProbe(candidate, key, payload), policy); requestsSent += 1;
          if (timed.durationMs >= baseline.durationMs + 1_700) {
            findings.push({
              code: 'SQLI_TIME_DIFFERENTIAL', title: 'Input produced a database-delay response',
              severity: 'HIGH', confidence: 'MEDIUM',
              description: 'A bounded two-second database-delay probe was materially slower than the baseline. Network variance and application delays can cause false positives, so this requires manual confirmation.',
              recommendation: 'Use parameterized queries and verify the suspected code path in a staging environment. Review query execution and database logs; do not expose database records during verification.',
              evidence: { url: baseUrl, parameter: key, dialect, baselineMs: baseline.durationMs, probeMs: timed.durationMs },
            });
          }
        }
        tested.push({ url: baseUrl, parameter: key, baselineStatus: baseline.status, baselineMs: baseline.durationMs });
      } catch {
        tested.push({ url: redactedUrl(candidate), parameter: key, error: 'Probe blocked, timed out, or endpoint unavailable' });
      }
    }
  }

  let postTestedParameters = 0;
  if (options.postPath && options.postField) {
    try {
      const post = await runPostBodySqlInjection(
        new URL(targetUrl),
        policy,
        approvedScope,
        options.postPath,
        options.postField,
        options.authConfig,
      );
      findings.push(...post.findings);
      tested.push(...post.tested);
      requestsSent += post.requestsSent;
      postTestedParameters = post.parametersTested;
    } catch (err) {
      tested.push({ path: 'post_sqli', error: err instanceof Error ? err.message.slice(0, 160) : 'POST SQLi setup failed' });
    }
  }

  const totalTested = parametersTested + postTestedParameters;
  return {
    module: 'sql_injection_safe',
    summary: totalTested
      ? `Bounded SQL injection indicators checked on ${parametersTested} GET parameter(s)${postTestedParameters ? ' and 1 configured POST field' : ''} (error/boolean/time-based)`
      : 'No eligible public GET query parameters were discovered and no POST endpoint was configured',
    scopeNote: 'This test does not dump data, alter records, authenticate against real accounts, or access private database services. It checks public GET parameters within the approved host scope, and — only when an admin configures a safe query/search endpoint — one guard-gated POST field. It never auto-submits discovered forms.',
    testedParameters: totalTested,
    requestsSent,
    tested,
    findings,
  };
}
