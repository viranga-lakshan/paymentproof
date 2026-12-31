import { randomUUID } from 'node:crypto';
import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { isLabHostAllowed } from '../../lib/network';

type InjectionFinding = {
  code: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  confidence: 'HIGH' | 'MEDIUM';
  description: string;
  recommendation: string;
  evidence: Record<string, string | number | boolean>;
};

const SENSITIVE_PARAM = /^(token|access_token|refresh_token|auth|authorization|password|passwd|secret|api[_-]?key|key|signature|sig|session|sessionid|csrf|nonce|code)$/i;
const MAX_CANDIDATES = 4;
const MAX_PARAMETERS = 4;
const MAX_BODY_BYTES = 128 * 1024;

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

/**
 * Template-expression markers that are always arithmetic (safe to evaluate on
 * any engine) and syntactically distinct enough to avoid cross-engine false
 * positives: each marker is wrapped in a unique random prefix/suffix, and a
 * hit is only counted when the exact computed-and-wrapped string comes back.
 */
function templatePayloads(marker: string): Array<{ engine: string; payload: string; expect: string }> {
  return [
    { engine: 'jinja2_twig', payload: `${marker}{{7*7}}${marker}`, expect: `${marker}49${marker}` },
    { engine: 'freemarker_el', payload: `${marker}\${7*7}${marker}`, expect: `${marker}49${marker}` },
    { engine: 'erb', payload: `${marker}<%= 7*7 %>${marker}`, expect: `${marker}49${marker}` },
    { engine: 'ruby_slim', payload: `${marker}#{7*7}${marker}`, expect: `${marker}49${marker}` },
  ];
}

/** Harmless, bounded canaries: an echoed marker (no side effect) and a short sleep (timing only). */
function commandPayloads(marker: string): Array<{ shell: string; outputPayload: string; timingPayload: string }> {
  return [
    { shell: 'posix_semicolon', outputPayload: `;echo ${marker}`, timingPayload: ';sleep 2' },
    { shell: 'posix_pipe', outputPayload: `|echo ${marker}`, timingPayload: '|sleep 2' },
    { shell: 'posix_subshell', outputPayload: `$(echo ${marker})`, timingPayload: '$(sleep 2)' },
    { shell: 'posix_backtick', outputPayload: `\`echo ${marker}\``, timingPayload: '`sleep 2`' },
  ];
}

async function observe(url: URL, policy: NetworkPolicy): Promise<{ status: number; bytes: number; durationMs: number; body: string }> {
  const response = await safeFetch(url.toString(), policy, {
    method: 'GET', timeoutMs: 5_000, maxBytes: MAX_BODY_BYTES, maxRedirects: 2,
    headers: { accept: 'text/html,application/json;q=0.9,*/*;q=0.5' },
  });
  return { status: response.status, bytes: response.body.length, durationMs: response.durationMs, body: response.body.toString('utf8') };
}

/**
 * Bounded, non-destructive server-side template injection (SSTI) and
 * OS command injection verification. Template payloads are plain arithmetic
 * (no file/network/process access); command payloads only ever `echo` a
 * random marker or `sleep` for a fixed two seconds — nothing is read,
 * written, deleted, or exfiltrated even when a payload is genuinely
 * interpreted by a shell or template engine.
 */
export async function runSafeInjectionProbesAssessment(targetUrl: string, approvedScope: string[]) {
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

  const findings: InjectionFinding[] = [];
  const tested: Array<Record<string, string | number>> = [];
  let requestsSent = 1;
  let parametersTested = 0;

  for (const candidate of [...candidates.values()].slice(0, MAX_CANDIDATES)) {
    for (const [key, original] of candidate.searchParams.entries()) {
      if (parametersTested >= MAX_PARAMETERS || SENSITIVE_PARAM.test(key)) continue;
      parametersTested += 1;
      const baseUrl = redactedUrl(candidate);
      const marker = `ppinj${randomUUID().replaceAll('-', '').slice(0, 12)}`;

      // ── Server-side template injection: arithmetic evaluation only ──
      try {
        for (const { engine, payload, expect } of templatePayloads(marker)) {
          const probe = await observe(buildProbe(candidate, key, original + payload), policy);
          requestsSent += 1;
          if (probe.body.includes(expect)) {
            findings.push({
              code: 'SSTI_EVALUATED',
              title: 'Server-side template injection: expression was evaluated',
              severity: 'CRITICAL',
              confidence: 'HIGH',
              description: `A bounded arithmetic template expression ("${engine}" syntax) was evaluated by the server and its computed result was reflected in the response. This proves template code reaches a template engine with attacker-controlled input.`,
              recommendation: 'Never pass user input into a template string that is itself re-parsed as a template. Treat all user input as data for a template\'s context, never as template source.',
              evidence: { url: baseUrl, parameter: key, engine },
            });
            break;
          }
        }
      } catch { /* probe blocked/timed out; continue to next technique */ }

      // ── OS command injection: marker echo (output-based) ──
      try {
        for (const { shell, outputPayload } of commandPayloads(marker)) {
          const probe = await observe(buildProbe(candidate, key, original + outputPayload), policy);
          requestsSent += 1;
          // The raw payload text itself contains the marker (it's inside the
          // injected command string), so a server that merely reflects input
          // unexecuted would already "contain" it — that is not evidence of
          // execution. Only count it when the marker appears WITHOUT the
          // shell syntax that was supposed to produce it, i.e. the command
          // syntax was stripped away (interpreted) rather than echoed back
          // verbatim.
          if (probe.body.includes(marker) && !probe.body.includes(outputPayload)) {
            findings.push({
              code: 'CMDI_OUTPUT_REFLECTED',
              title: 'OS command injection: injected command output was reflected',
              severity: 'CRITICAL',
              confidence: 'HIGH',
              description: `A harmless "echo <random-marker>" command appended using ${shell} shell metacharacters was executed and its output reflected in the response. The marker never appears anywhere else, so this is strong, directly reproduced evidence of command injection.`,
              recommendation: 'Never build shell commands from user input. Use safe APIs that avoid a shell entirely (e.g. execve-style argument arrays), and validate/allow-list input strictly if a shell cannot be avoided.',
              evidence: { url: baseUrl, parameter: key, shell },
            });
            break;
          }
        }
      } catch { /* probe blocked/timed out; continue to timing technique */ }

      // ── OS command injection: bounded 2s sleep (timing-based, blind) ──
      try {
        const baseline = await observe(candidate, policy);
        requestsSent += 1;
        for (const { shell, timingPayload } of commandPayloads(marker)) {
          const timed = await observe(buildProbe(candidate, key, original + timingPayload), policy);
          requestsSent += 1;
          if (timed.durationMs >= baseline.durationMs + 1_700) {
            findings.push({
              code: 'CMDI_TIME_DIFFERENTIAL',
              title: 'OS command injection: input produced a command-delay response',
              severity: 'HIGH',
              confidence: 'MEDIUM',
              description: `A bounded two-second "sleep" probe (${shell} shell metacharacters) was materially slower than the baseline request. Network variance and application-level delays can also cause this, so it requires manual confirmation.`,
              recommendation: 'Never build shell commands from user input. Verify the suspected code path in a staging environment before treating this as confirmed.',
              evidence: { url: baseUrl, parameter: key, shell, baselineMs: baseline.durationMs, probeMs: timed.durationMs },
            });
            break;
          }
        }
        tested.push({ url: baseUrl, parameter: key, baselineStatus: baseline.status, baselineMs: baseline.durationMs });
      } catch {
        tested.push({ url: baseUrl, parameter: key, error: 'Probe blocked, timed out, or endpoint unavailable' });
      }
    }
  }

  return {
    module: 'injection_probes_safe',
    summary: parametersTested
      ? 'Bounded template-injection and command-injection indicators checked on discovered GET parameters'
      : 'No eligible public GET query parameters were discovered',
    scopeNote: 'This test only sends arithmetic template expressions and harmless echo/sleep shell canaries to public GET parameters within the approved scope. It never reads, writes, or deletes any file, process, or data.',
    testedParameters: parametersTested,
    requestsSent,
    tested,
    findings,
  };
}
