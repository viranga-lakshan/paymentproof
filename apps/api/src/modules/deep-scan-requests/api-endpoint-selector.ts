import { classifyProductionRequest } from './production-safety-guard';

const STATIC_EXT_RE = /\.(?:css|js|mjs|cjs|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|otf|mp4|webm|pdf|zip)$/i;
const STATIC_SEGMENT_RE = /(?:^|\/)(?:_next\/static|_next\/image|static\/|assets\/|fonts\/|images\/|~partytown|partytown\/proxytown|favicon)/i;
const LOCALE_ROOT_RE = /^\/(?:[a-z]{2}(?:-[a-z]{2})?)?$/i;
const API_BASE_PREFIX_RE = /^\/(?:api|v\d+(?:\.\d+)?|api\/v\d+(?:\.\d+)?)\/?$/i;
const JS_NOISE_RE = /['"`(){};,\s$]/;

/**
 * Filters out static assets, Next.js build chunks, Partytown proxies,
 * bare API base prefixes (/api, /v1, /v2), malformed JS snippets/template strings,
 * and locale root pages so only genuine safe API/application endpoints remain.
 */
export function isLikelyApiEndpoint(path: string): boolean {
  const clean = (path.split('?')[0] || '').trim();
  if (!clean.startsWith('/') || clean.length > 160) return false;
  if (JS_NOISE_RE.test(clean)) return false;
  if (LOCALE_ROOT_RE.test(clean)) return false;
  if (API_BASE_PREFIX_RE.test(clean)) return false;
  if (STATIC_EXT_RE.test(clean)) return false;
  if (STATIC_SEGMENT_RE.test(clean)) return false;
  return true;
}

export interface SelectedApiAuthzPaths {
  unauthenticatedPath: string;
  ownerResourcePath: string;
  crossTenantResourcePath: string;
  source: 'slm' | 'heuristic';
}

function heuristicSelect(filtered: string[]): SelectedApiAuthzPaths {
  const apiPreferred = filtered.filter((p) => /\/(api|graphql|gql|v\d+)\b/i.test(p));
  const pool = apiPreferred.length > 0 ? apiPreferred : filtered;

  const authPath =
    pool.find((p) => /\/(me|user|users\/me|account|profile|session|auth\/me|whoami)\b/i.test(p)) ??
    pool[0] ??
    '';

  const resourcePath =
    pool.find((p) => /\/(orders?|invoices?|payments?|billing|records?|tenants?|cart|bookings?)(?:\/|$)/i.test(p)) ??
    pool.find((p) => p !== authPath) ??
    authPath;

  const crossTenantPath =
    pool.find((p) => p !== authPath && /\/(orders?|invoices?|payments?|records?|tenants?)\/\d+/i.test(p)) ??
    resourcePath;

  return {
    unauthenticatedPath: authPath,
    ownerResourcePath: resourcePath,
    crossTenantResourcePath: crossTenantPath,
    source: 'heuristic',
  };
}

/**
 * Ranks discovered endpoints and selects the best candidates for
 * unauthenticated, owner-resource, and cross-tenant IDOR checks.
 * Uses an optional local Small Language Model (e.g. Ollama) when configured,
 * strictly constrained to choose only from the supplied candidate list,
 * and falls back cleanly to deterministic heuristics.
 */
export async function selectApiAuthzPaths(
  rawCandidates: string[],
  options: { slmBaseUrl?: string; slmModel?: string } = {},
): Promise<SelectedApiAuthzPaths> {
  const filtered = [
    ...new Set(
      rawCandidates
        .map((p) => (p.split('?')[0] || '').trim())
        .filter((p) =>
          isLikelyApiEndpoint(p) &&
          classifyProductionRequest(p, 'GET', { purpose: 'authenticated_read_only_resource' }).allowed,
        ),
    ),
  ].slice(0, 40);
  const fallback = heuristicSelect(filtered);

  if (!options.slmBaseUrl || filtered.length === 0) {
    return fallback;
  }

  const candidateSet = new Set(filtered);
  const baseUrl = options.slmBaseUrl.replace(/\/+$/, '');
  const model = options.slmModel || 'qwen2.5:1.5b';

  const prompt = [
    'You are an API security endpoint classifier.',
    'Choose the best 3 paths STRICTLY from the candidate list below (do not invent new paths).',
    'Return valid JSON with exact keys: unauthenticatedPath, ownerResourcePath, crossTenantResourcePath.',
    `Candidates: ${JSON.stringify(filtered)}`,
  ].join('\n');

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    try {
      const response = await fetch(`${baseUrl}/api/generate`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ model, prompt, stream: false, format: 'json' }),
        signal: controller.signal,
      });
      if (!response.ok) return fallback;
      const body = (await response.json()) as { response?: string };
      if (!body.response) return fallback;
      const parsed = JSON.parse(body.response) as Partial<SelectedApiAuthzPaths>;

      // Anti-hallucination guard: only accept paths present in the actual discovered candidateSet
      const unauth = typeof parsed.unauthenticatedPath === 'string' && candidateSet.has(parsed.unauthenticatedPath)
        ? parsed.unauthenticatedPath
        : fallback.unauthenticatedPath;
      const owner = typeof parsed.ownerResourcePath === 'string' && candidateSet.has(parsed.ownerResourcePath)
        ? parsed.ownerResourcePath
        : fallback.ownerResourcePath;
      const cross = typeof parsed.crossTenantResourcePath === 'string' && candidateSet.has(parsed.crossTenantResourcePath)
        ? parsed.crossTenantResourcePath
        : fallback.crossTenantResourcePath;

      return {
        unauthenticatedPath: unauth,
        ownerResourcePath: owner,
        crossTenantResourcePath: cross,
        source: 'slm',
      };
    } finally {
      clearTimeout(timer);
    }
  } catch {
    return fallback;
  }
}
