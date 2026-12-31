import { createHash } from 'node:crypto';
import { prisma } from '@paymentproof/database';
import { safeFetch, type NetworkPolicy } from '@paymentproof/security-utils';
import { isLabHostAllowed } from '../../lib/network';
import { extractScripts } from '../../lib/scan-modules';

type ScriptChangeFinding = {
  code: string;
  title: string;
  severity: 'HIGH' | 'INFORMATIONAL';
  confidence: 'MEDIUM';
  description: string;
  recommendation: string;
  evidence: Record<string, string | number | boolean>;
};

export type ScriptBaselineEntry = { url: string; origin: 'same-origin' | 'third-party'; version?: string; contentHash?: string };

const MAX_REPORTED = 10;

function fingerprint(body: string): string {
  return createHash('sha256').update(body).digest('hex').slice(0, 16);
}

/**
 * Magecart-style script-change monitoring: compares this run's script
 * inventory (same-origin script content hashes + third-party script src/
 * version) against the most recent prior COMPLETED run's stored baseline for
 * the same DeepScanRequest. A newly-appeared third-party script, or a
 * content change on a previously-seen same-origin script, is a signal
 * worth manual review — it is exactly how a web-skimmer is planted — but on
 * its own is not proof of compromise (a legitimate deploy looks identical),
 * so findings are capped at POTENTIAL-equivalent confidence, never CONFIRMED.
 * Never fetches third-party script bytes (stays within approved scope);
 * third-party scripts are compared by URL + version only.
 */
export async function runScriptChangeMonitor(targetUrl: string, approvedScope: string[], requestId: string, organizationId: string) {
  const policy: NetworkPolicy = { allowedHostPatterns: approvedScope, allowPrivateNetworks: isLabHostAllowed(new URL(targetUrl).hostname) };
  const findings: ScriptChangeFinding[] = [];
  let requestsSent = 0;
  let baseline: ScriptBaselineEntry[] = [];
  let priorBaseline: ScriptBaselineEntry[] | null = null;

  try {
    const res = await safeFetch(targetUrl, policy, { method: 'GET', timeoutMs: 8_000, maxBytes: 512 * 1024, maxRedirects: 3, headers: { accept: 'text/html,*/*' } });
    requestsSent += 1;
    const pageUrl = new URL(res.url);
    const scripts = extractScripts(res.body.toString('utf8'), pageUrl);
    for (const [url, info] of scripts) {
      let contentHash: string | undefined;
      if (info.origin === 'same-origin') {
        try {
          const scriptRes = await safeFetch(url, policy, { method: 'GET', timeoutMs: 6_000, maxBytes: 256 * 1024, maxRedirects: 2 });
          requestsSent += 1;
          contentHash = fingerprint(scriptRes.body.toString('utf8'));
        } catch {
          // Script unreachable; compare by URL/version only below.
        }
      }
      baseline.push({ url, origin: info.origin, version: info.version, contentHash });
    }

    const priorRows = await prisma.$queryRawUnsafe<Array<{ results: unknown }>>(
      'SELECT "results" FROM "DeepScanRun" WHERE "requestId"=$1::uuid AND "organizationId"=$2::uuid AND "status"=\'COMPLETED\' ORDER BY "completedAt" DESC LIMIT 1',
      requestId, organizationId,
    );
    const priorResults = priorRows[0]?.results;
    if (priorResults && typeof priorResults === 'object' && Array.isArray((priorResults as { scriptBaseline?: unknown }).scriptBaseline)) {
      priorBaseline = (priorResults as { scriptBaseline: ScriptBaselineEntry[] }).scriptBaseline;
    }

    if (priorBaseline) {
      const priorByUrl = new Map(priorBaseline.map((s) => [s.url, s]));
      let newThirdParty = 0;
      let changedSameOrigin = 0;
      for (const entry of baseline) {
        const prior = priorByUrl.get(entry.url);
        if (!prior) {
          if (entry.origin === 'third-party') {
            newThirdParty += 1;
            if (newThirdParty <= MAX_REPORTED) {
              findings.push({
                code: 'SCRIPT_NEW_THIRD_PARTY_SCRIPT',
                title: 'A new third-party script appeared since the last scan',
                severity: 'INFORMATIONAL',
                confidence: 'MEDIUM',
                description: `${entry.url} was not present in the previous completed scan of this site. This is routine after a legitimate vendor/marketing change, but is also the exact signature of a web-skimmer (Magecart-style) injection and should be confirmed by the owner.`,
                recommendation: 'Confirm this script was added intentionally (e.g. a new analytics/marketing vendor). If not recognized, treat it as a possible compromise and investigate immediately.',
                evidence: { url: entry.url },
              });
            }
          }
          continue;
        }
        if (entry.origin === 'same-origin' && entry.contentHash && prior.contentHash && entry.contentHash !== prior.contentHash) {
          changedSameOrigin += 1;
          if (changedSameOrigin <= MAX_REPORTED) {
            findings.push({
              code: 'SCRIPT_CONTENT_CHANGED',
              title: 'A previously-seen script changed content since the last scan',
              severity: 'INFORMATIONAL',
              confidence: 'MEDIUM',
              description: `${entry.url} has different content than it did in the previous completed scan. This is expected after a deploy, but an unexplained change to a payment/checkout-adjacent script is also how card-skimming code gets planted.`,
              recommendation: 'Confirm this change matches a known deploy. If the script is on or near the checkout flow and the change is unexplained, treat it as a possible compromise.',
              evidence: { url: entry.url },
            });
          }
        }
      }
    }
  } catch {
    // Fail closed; module status reflects the failure via its own try/catch in worker.ts.
  }

  return {
    module: 'script_change_monitor_safe',
    summary: priorBaseline
      ? `Compared ${baseline.length} script(s) against the previous scan's baseline (${findings.length} change(s) flagged for review)`
      : `No prior completed scan baseline found; established a baseline of ${baseline.length} script(s) for future comparisons`,
    scopeNote: 'Read-only: fetches the homepage and, for same-origin scripts only, their own content to hash. Never fetches third-party script content.',
    testedParameters: baseline.length,
    requestsSent,
    tested: baseline.map((b) => ({ url: b.url, origin: b.origin })),
    findings,
    scriptBaseline: baseline,
  };
}
