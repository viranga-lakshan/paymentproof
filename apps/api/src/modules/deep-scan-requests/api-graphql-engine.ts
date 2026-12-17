import { redactHeaders, redactString, safeFetch, type NetworkPolicy, type SafeResponse } from '@paymentproof/security-utils';
import { randomUUID } from 'node:crypto';
import { isLikelyApiEndpoint } from './api-endpoint-selector';
import type { ScanModule } from '../../lib/scan-modules';

export type Classification = 'CONFIRMED' | 'POTENTIAL' | 'INFORMATIONAL' | 'NOT_TESTED' | 'ERROR';

export type AdvancedApiFinding = {
  id: string;
  code: string;
  category: string;
  title: string;
  endpoint: string;
  method: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  classification: Classification;
  verificationStatus: Classification;
  discoverySource: string;
  description: string;
  technicalImpact: string;
  reproduction: string;
  recommendation: string;
  evidence: Record<string, unknown>;
};

export type ApiInventoryEntry = {
  endpoint: string;
  host: string;
  version: string;
  methods: string[];
  authRequirement: 'PUBLIC' | 'AUTH_INDICATED' | 'UNAUTHENTICATED_CONFIRMED' | 'UNKNOWN';
  contentType: string;
  discoverySource: string;
  deprecated?: boolean;
};

export type GraphqlSummary = {
  endpoint: string;
  available: boolean;
  ideExposed: boolean;
  introspectionEnabled: boolean;
  fieldSuggestionsEnabled: boolean;
  batchQueriesAccepted: boolean;
  typeCount: number;
  queryCount: number;
  mutationCount: number;
  sensitiveFieldNames: string[];
  deprecatedFieldCount: number;
  serverIndicators: string[];
};

export type AdvancedApiGraphqlResult = {
  discoveryStats: {
    totalEndpoints: number;
    restEndpoints: number;
    graphqlEndpoints: number;
    openApiSpecsFound: number;
    publicDocsFound: number;
    deprecatedVersionsFound: number;
  };
  inventory: ApiInventoryEntry[];
  graphqlResults: GraphqlSummary[];
  notTestedChecks: Array<{ check: string; reason: string }>;
  findings: AdvancedApiFinding[];
  requestsSent: number;
  coverageNote: string;
  limitationsNote: string;
};

const OPENAPI_PATHS = [
  '/openapi.json',
  '/swagger.json',
  '/v3/api-docs',
  '/v2/api-docs',
  '/api-docs',
  '/swagger-ui.html',
  '/docs',
];

const GRAPHQL_PATHS = [
  '/graphql',
  '/api/graphql',
  '/v1/graphql',
  '/gql',
  '/graphiql',
  '/playground',
];

const SENSITIVE_PROP_RE = /^(password|password_?hash|passwd|secret|api_?key|private_?key|token|access_?token|refresh_?token|session_?id|ssn|tax_?id|credit_?card|card_?number|cvv|pin|salt|internal_?id)$/i;
const ADMIN_OR_SENSITIVE_PATH_RE = /\/(admin|internal|debug|actuator|metrics|env|config|users|accounts|orders|payments|invoices|billing|me|profile|session)\b/i;
const STACK_OR_ERROR_RE = /(SQLSTATE|SyntaxError|TypeError|ReferenceError|PrismaClient|Sequelize|Hibernate|Traceback \(most recent call last\)|at Object\.|at Module\.|node_modules\/|Exception in thread|pg_catalog|ORA-\d{4,5})/i;
const VERSION_RE = /\/(v\d+(?:\.\d+)?)\b/i;

function extractVersion(endpoint: string): string {
  const m = endpoint.match(VERSION_RE);
  return m ? m[1]!.toLowerCase() : 'unversioned';
}

function isHtmlBody(res: SafeResponse): boolean {
  const ct = String(res.headers['content-type'] ?? '').toLowerCase();
  const head = res.body.subarray(0, 256).toString('utf8').trimStart().toLowerCase();
  return ct.includes('text/html') || head.startsWith('<!doctype') || head.startsWith('<html');
}

function isJsonBody(res: SafeResponse): boolean {
  const ct = String(res.headers['content-type'] ?? '').toLowerCase();
  const head = res.body.subarray(0, 256).toString('utf8').trimStart();
  return ct.includes('application/json') || ct.includes('+json') || head.startsWith('{') || head.startsWith('[');
}

function collectSensitiveJsonKeys(obj: unknown, depth = 0, out = new Set<string>()): string[] {
  if (depth > 4 || !obj || typeof obj !== 'object') return [...out];
  if (Array.isArray(obj)) {
    for (const item of obj.slice(0, 5)) collectSensitiveJsonKeys(item, depth + 1, out);
    return [...out];
  }
  for (const [k, v] of Object.entries(obj)) {
    if (SENSITIVE_PROP_RE.test(k)) out.add(k);
    if (v && typeof v === 'object') collectSensitiveJsonKeys(v, depth + 1, out);
  }
  return [...out];
}

function makeFinding(
  partial: Omit<AdvancedApiFinding, 'id' | 'verificationStatus'>,
): AdvancedApiFinding {
  return {
    ...partial,
    id: randomUUID(),
    verificationStatus: partial.classification,
  };
}

/**
 * Automated REST API & GraphQL Discovery + Security Assessment Engine.
 * Operates strictly within `policy` via `safeFetch` with bounded concurrency,
 * request caps, response limits, and full secret redaction.
 */
export async function runAdvancedApiAndGraphqlAssessment(input: {
  targetUrl: string;
  policy: NetworkPolicy;
  passiveModules?: ScanModule[];
}): Promise<AdvancedApiGraphqlResult> {
  const base = new URL(input.targetUrl);
  const host = base.hostname.toLowerCase();
  const findings: AdvancedApiFinding[] = [];
  const inventoryMap = new Map<string, ApiInventoryEntry>();
  const graphqlResults: GraphqlSummary[] = [];
  const notTestedChecks: Array<{ check: string; reason: string }> = [
    {
      check: 'Authenticated IDOR / Cross-Tenant Object Authorization',
      reason: 'Requires explicitly authorized synthetic test identities (Account A / Account B) configured separately.',
    },
    {
      check: 'Destructive State-Changing Mutations (POST/PUT/DELETE)',
      reason: 'Intentionally excluded to protect target data integrity in automated runs.',
    },
  ];

  let requestsSent = 0;
  let openApiSpecsFound = 0;
  let publicDocsFound = 0;

  const upsertInventory = (entry: Omit<ApiInventoryEntry, 'host' | 'version'>) => {
    const raw = (entry.endpoint.split('?')[0] || '/').split(/['"`),;\s]/)[0] || '/';
    const cleanPath = raw.startsWith('/') ? raw : `/${raw}`;
    if (!isLikelyApiEndpoint(cleanPath)) return;
    const key = cleanPath;
    const existing = inventoryMap.get(key);
    if (existing) {
      existing.methods = [...new Set([...existing.methods, ...entry.methods])];
      if (existing.authRequirement === 'UNKNOWN' && entry.authRequirement !== 'UNKNOWN') {
        existing.authRequirement = entry.authRequirement;
      }
      if (existing.contentType === 'unknown' && entry.contentType !== 'unknown') {
        existing.contentType = entry.contentType;
      }
      if (entry.deprecated) existing.deprecated = true;
      return;
    }
    inventoryMap.set(key, {
      ...entry,
      endpoint: cleanPath,
      host,
      version: extractVersion(cleanPath),
    });
  };

  // 1. Ingest already-discovered endpoints from passive crawl & surface analysis
  const graphqlCandidates = new Set<string>(GRAPHQL_PATHS);
  for (const mod of input.passiveModules ?? []) {
    const data = mod.data as Record<string, unknown> | undefined;
    if (!data) continue;
    if (Array.isArray(data.apiDiscovery)) {
      for (const item of data.apiDiscovery) {
        if (!item || typeof item !== 'object') continue;
        const ep = (item as { endpoint?: unknown; methods?: unknown; authIndicators?: unknown }).endpoint;
        if (typeof ep === 'string' && ep.startsWith('/')) {
          const methods = Array.isArray((item as { methods?: unknown }).methods)
            ? ((item as { methods: unknown[] }).methods).filter((m): m is string => typeof m === 'string')
            : ['GET'];
          const authIndicators = Array.isArray((item as { authIndicators?: unknown }).authIndicators)
            ? ((item as { authIndicators: unknown[] }).authIndicators)
            : [];
          upsertInventory({
            endpoint: ep,
            methods: methods.length ? methods : ['GET'],
            authRequirement: authIndicators.length > 0 ? 'AUTH_INDICATED' : 'UNKNOWN',
            contentType: 'unknown',
            discoverySource: 'frontend_source_inspection',
          });
          if (/graphql|gql/i.test(ep)) graphqlCandidates.add(ep.split('?')[0]!);
        }
      }
    }
    if (Array.isArray(data.discoveredApiRoutes)) {
      for (const route of data.discoveredApiRoutes) {
        if (typeof route === 'string' && route.startsWith('/')) {
          upsertInventory({
            endpoint: route,
            methods: ['GET'],
            authRequirement: 'UNKNOWN',
            contentType: 'unknown',
            discoverySource: 'public_surface_analysis',
          });
          if (/graphql|gql/i.test(route)) graphqlCandidates.add(route.split('?')[0]!);
        }
      }
    }
  }

  // 2. Bounded OpenAPI / Swagger / Docs discovery
  for (const docPath of OPENAPI_PATHS) {
    if (requestsSent >= 40) break;
    const url = new URL(docPath, base);
    try {
      requestsSent += 1;
      const res = await safeFetch(url.toString(), input.policy, {
        method: 'GET',
        timeoutMs: 4_000,
        maxBytes: 128 * 1024,
        maxRedirects: 2,
        headers: { accept: 'application/json,text/html,*/*' },
      });
      if (res.status >= 200 && res.status < 300) {
        if (isJsonBody(res)) {
          try {
            const parsed = JSON.parse(res.body.toString('utf8')) as {
              openapi?: string;
              swagger?: string;
              paths?: Record<string, Record<string, { deprecated?: boolean }>>;
            };
            if ((parsed.openapi || parsed.swagger) && parsed.paths && typeof parsed.paths === 'object') {
              openApiSpecsFound += 1;
              publicDocsFound += 1;
              const pathEntries = Object.entries(parsed.paths).slice(0, 40);
              for (const [p, ops] of pathEntries) {
                const methods = ops && typeof ops === 'object'
                  ? Object.keys(ops).map((m) => m.toUpperCase()).filter((m) => ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD'].includes(m))
                  : ['GET'];
                const deprecated = Boolean(ops && typeof ops === 'object' && Object.values(ops).some((op) => op?.deprecated));
                upsertInventory({
                  endpoint: p.startsWith('/') ? p : `/${p}`,
                  methods: methods.length ? methods : ['GET'],
                  authRequirement: 'UNKNOWN',
                  contentType: 'application/json',
                  discoverySource: `openapi_spec (${docPath})`,
                  deprecated,
                });
                if (/graphql|gql/i.test(p)) graphqlCandidates.add(p.startsWith('/') ? p : `/${p}`);
              }
              findings.push(makeFinding({
                code: 'API_OPENAPI_SPEC_EXPOSED',
                category: 'API Discovery & Exposure',
                title: 'OpenAPI / Swagger specification is publicly accessible',
                endpoint: docPath,
                method: 'GET',
                severity: 'LOW',
                confidence: 'HIGH',
                classification: 'INFORMATIONAL',
                discoverySource: docPath,
                description: `Publicly accessible API specification (${parsed.openapi ?? parsed.swagger}) exposed ${Object.keys(parsed.paths).length} route definition(s).`,
                technicalImpact: 'Exposes full endpoint paths, parameter names, and data schemas to unauthenticated visitors.',
                reproduction: `GET ${url.toString()} -> HTTP ${res.status} (${Object.keys(parsed.paths).length} paths)`,
                recommendation: 'Restrict internal or staging OpenAPI/Swagger specifications to authenticated developers or private networks.',
                evidence: { specVersion: String(parsed.openapi ?? parsed.swagger), pathCount: Object.keys(parsed.paths).length },
              }));
            }
          } catch { /* Non-JSON or malformed spec; ignore */ }
        } else if (isHtmlBody(res) && /swagger|redoc|openapi|api docs/i.test(res.body.subarray(0, 4096).toString('utf8'))) {
          publicDocsFound += 1;
          findings.push(makeFinding({
            code: 'API_PUBLIC_DOCS_EXPOSED',
            category: 'API Discovery & Exposure',
            title: 'Interactive API documentation page is publicly accessible',
            endpoint: docPath,
            method: 'GET',
            severity: 'LOW',
            confidence: 'MEDIUM',
            classification: 'INFORMATIONAL',
            discoverySource: docPath,
            description: `Public documentation UI indicator observed at ${docPath}.`,
            technicalImpact: 'Provides an interactive map of API endpoints if not intended for public consumers.',
            reproduction: `GET ${url.toString()} -> HTTP ${res.status}`,
            recommendation: 'Verify whether public API documentation is intentional; gate internal docs behind authentication.',
            evidence: { status: res.status, endpoint: docPath },
          }));
        }
      }
    } catch { /* Bounded probe failure; continue safely */ }
  }

  // 3. Check only for explicitly deprecated API routes (v1/v2 coexistence alone is not a vulnerability)
  const versions = new Set([...inventoryMap.values()].map((e) => e.version).filter((v) => v !== 'unversioned'));
  const deprecatedCount = [...inventoryMap.values()].filter((e) => e.deprecated).length;
  if (deprecatedCount > 0) {
    findings.push(makeFinding({
      code: 'API_MULTIPLE_OR_DEPRECATED_VERSIONS',
      category: 'API Configuration',
      title: 'Deprecated API routes detected in public specification',
      endpoint: [...inventoryMap.values()].find((e) => e.deprecated)?.endpoint ?? '/',
      method: 'GET',
      severity: 'LOW',
      confidence: 'MEDIUM',
      classification: 'INFORMATIONAL',
      discoverySource: 'api_inventory',
      description: `Detected ${deprecatedCount} deprecated route(s) across API version(s): ${[...versions].join(', ') || 'unversioned'}.`,
      technicalImpact: 'Deprecated API routes can lag behind newer authorization or validation controls.',
      reproduction: 'Observed in discovered OpenAPI specification.',
      recommendation: 'Decommission deprecated API routes or confirm they enforce equivalent authorization and validation.',
      evidence: { versions: [...versions], deprecatedCount },
    }));
  }

  // 4. Bounded REST API Security Checks (up to 10 prioritized endpoints, safe GET/OPTIONS only)
  const prioritizedRest = [...inventoryMap.values()]
    .filter((e) => !/graphql|gql/i.test(e.endpoint))
    .sort((a, b) => Number(ADMIN_OR_SENSITIVE_PATH_RE.test(b.endpoint)) - Number(ADMIN_OR_SENSITIVE_PATH_RE.test(a.endpoint)))
    .slice(0, 10);

  let corsChecked = false;
  let inputValidationProbes = 0;

  for (const entry of prioritizedRest) {
    if (requestsSent >= 55) break;
    const epUrl = new URL(entry.endpoint, base);
    try {
      requestsSent += 1;
      const res = await safeFetch(epUrl.toString(), input.policy, {
        method: 'GET',
        timeoutMs: 4_500,
        maxBytes: 64 * 1024,
        maxRedirects: 2,
        headers: { accept: 'application/json,*/*', origin: 'https://untrusted-origin-check.example' },
      });
      const ct = String(res.headers['content-type'] ?? '').toLowerCase() || 'unknown';
      entry.contentType = ct;

      const html = isHtmlBody(res);
      const json = isJsonBody(res);
      const redactedRespHeaders = redactHeaders(res.headers as Record<string, string | string[] | undefined>);

      // CORS misconfiguration check (only once per root cause to prevent duplicates)
      if (!corsChecked) {
        const acao = String(res.headers['access-control-allow-origin'] ?? '');
        const acac = String(res.headers['access-control-allow-credentials'] ?? '').toLowerCase();
        if ((acao === '*' && acac === 'true') || (acao === 'https://untrusted-origin-check.example' && acac === 'true')) {
          corsChecked = true;
          findings.push(makeFinding({
            code: 'API_PERMISSIVE_CORS_CREDENTIALS',
            category: 'API Security Configuration',
            title: 'API reflects untrusted Origin or allows wildcard CORS with credentials',
            endpoint: entry.endpoint,
            method: 'GET',
            severity: 'HIGH',
            confidence: 'HIGH',
            classification: 'CONFIRMED',
            discoverySource: entry.discoverySource,
            description: `API endpoint ${entry.endpoint} returned Access-Control-Allow-Origin: "${acao}" together with Access-Control-Allow-Credentials: true.`,
            technicalImpact: 'Allows malicious third-party origins to read authenticated cross-origin API responses from a victim browser.',
            reproduction: `GET ${epUrl.toString()} with Origin: https://untrusted-origin-check.example -> ACAO=${acao}, ACAC=${acac}`,
            recommendation: 'Allow only an explicit list of trusted origins and never combine wildcard/reflected origins with Access-Control-Allow-Credentials: true.',
            evidence: { acao, acac, endpoint: entry.endpoint },
          }));
        }
      }

      if (res.status >= 200 && res.status < 300 && json && !html) {
        // Unauthenticated sensitive JSON endpoint check
        let parsedJson: unknown = null;
        try {
          parsedJson = JSON.parse(res.body.toString('utf8'));
        } catch { /* ignore */ }

        const sensitiveKeys = collectSensitiveJsonKeys(parsedJson);
        if (sensitiveKeys.length > 0) {
          findings.push(makeFinding({
            code: 'API_BOPLA_SENSITIVE_PROPERTIES_EXPOSED',
            category: 'Broken Object Property Level Authorization',
            title: 'Public JSON API response exposes sensitive property names',
            endpoint: entry.endpoint,
            method: 'GET',
            severity: 'HIGH',
            confidence: 'HIGH',
            classification: 'CONFIRMED',
            discoverySource: entry.discoverySource,
            description: `Unauthenticated GET ${entry.endpoint} returned JSON containing sensitive property key(s): ${sensitiveKeys.join(', ')}. Values are intentionally redacted.`,
            technicalImpact: 'Exposes sensitive object properties (credentials, tokens, or internal identifiers) to unauthorized callers.',
            reproduction: `GET ${epUrl.toString()} -> HTTP ${res.status} JSON containing keys [${sensitiveKeys.join(', ')}]`,
            recommendation: 'Filter API response DTOs/serializers on the server to return only explicitly allowed public properties.',
            evidence: { sensitiveKeys, status: res.status },
          }));
        }

        if (ADMIN_OR_SENSITIVE_PATH_RE.test(entry.endpoint)) {
          entry.authRequirement = 'UNAUTHENTICATED_CONFIRMED';
          const cacheControl = String(res.headers['cache-control'] ?? '').toLowerCase();
          findings.push(makeFinding({
            code: 'API_UNAUTHENTICATED_SENSITIVE_ENDPOINT',
            category: 'API Authentication',
            title: 'Sensitive-looking API endpoint returned 2xx JSON without authentication',
            endpoint: entry.endpoint,
            method: 'GET',
            severity: sensitiveKeys.length > 0 ? 'HIGH' : 'MEDIUM',
            confidence: sensitiveKeys.length > 0 ? 'HIGH' : 'MEDIUM',
            classification: sensitiveKeys.length > 0 ? 'CONFIRMED' : 'POTENTIAL',
            discoverySource: entry.discoverySource,
            description: `GET ${entry.endpoint} returned HTTP ${res.status} JSON without an Authorization header.${!cacheControl.includes('no-store') ? ' Cache-Control: no-store is also absent.' : ''}`,
            technicalImpact: 'May expose user, account, order, or administrative data to unauthenticated callers.',
            reproduction: `GET ${epUrl.toString()} (no auth headers) -> HTTP ${res.status} (${ct})`,
            recommendation: 'Enforce authentication and role/ownership authorization middleware on protected endpoints and set Cache-Control: private, no-store.',
            evidence: { status: res.status, contentType: ct, cacheControl: cacheControl || 'missing', headers: redactedRespHeaders },
          }));
        }

        // Safe bounded input-validation probe (invalid type / negative boundary via GET query params)
        if (inputValidationProbes < 4 && requestsSent < 55) {
          inputValidationProbes += 1;
          requestsSent += 1;
          const probeUrl = new URL(epUrl);
          probeUrl.searchParams.set('id', 'invalid_type_abc');
          probeUrl.searchParams.set('limit', '-1');
          const probeRes = await safeFetch(probeUrl.toString(), input.policy, {
            method: 'GET',
            timeoutMs: 4_000,
            maxBytes: 32 * 1024,
            maxRedirects: 1,
            headers: { accept: 'application/json,*/*' },
          }).catch(() => null);
          if (probeRes) {
            const bodySample = probeRes.body.toString('utf8');
            if (probeRes.status >= 500 || STACK_OR_ERROR_RE.test(bodySample)) {
              findings.push(makeFinding({
                code: 'API_IMPROPER_INPUT_VALIDATION_OR_ERROR_LEAK',
                category: 'API Input Validation',
                title: 'API returned unhandled 5xx error or internal stack trace on invalid query input',
                endpoint: entry.endpoint,
                method: 'GET',
                severity: 'MEDIUM',
                confidence: STACK_OR_ERROR_RE.test(bodySample) ? 'HIGH' : 'MEDIUM',
                classification: STACK_OR_ERROR_RE.test(bodySample) ? 'CONFIRMED' : 'POTENTIAL',
                discoverySource: 'bounded_input_validation_probe',
                description: redactString(`GET ${entry.endpoint} with invalid boundary query parameters returned HTTP ${probeRes.status}${STACK_OR_ERROR_RE.test(bodySample) ? ' with internal error/framework signature.' : '.'}`),
                technicalImpact: 'Improper input validation causes unhandled server exceptions and can leak internal database/framework details.',
                reproduction: `GET ${entry.endpoint}?id=invalid_type_abc&limit=-1 -> HTTP ${probeRes.status}`,
                recommendation: 'Validate query parameter schemas strictly (reject invalid types with HTTP 400) and return generic error envelopes without stack traces.',
                evidence: { status: probeRes.status, errorSignatureMatched: STACK_OR_ERROR_RE.test(bodySample) },
              }));
            }
          }
        }
      }
    } catch { /* Bounded endpoint failure; continue */ }
  }

  // 5. Automated GraphQL Discovery & Safe Bounded Security Checks
  for (const gqlPath of [...graphqlCandidates].slice(0, 6)) {
    if (requestsSent >= 65) break;
    const gqlUrl = new URL(gqlPath, base);
    try {
      requestsSent += 1;
      const probe = await safeFetch(gqlUrl.toString(), input.policy, {
        method: 'POST',
        timeoutMs: 5_000,
        maxBytes: 128 * 1024,
        maxRedirects: 1,
        headers: { 'content-type': 'application/json', accept: 'application/json,text/html,*/*' },
        body: JSON.stringify({ query: '{ __typename }' }),
      });

      const bodyText = probe.body.toString('utf8');
      const ideExposed = isHtmlBody(probe) && /graphiql|graphql playground|apollo sandbox/i.test(bodyText);
      let isGraphql = false;
      let parsed: { data?: Record<string, unknown>; errors?: Array<{ message?: string; extensions?: unknown }> } | null = null;
      if (isJsonBody(probe)) {
        try {
          parsed = JSON.parse(bodyText) as { data?: Record<string, unknown>; errors?: Array<{ message?: string; extensions?: unknown }> };
          if (parsed && (parsed.data?.__typename !== undefined || Array.isArray(parsed.errors))) {
            isGraphql = true;
          }
        } catch { /* not JSON */ }
      }

      if (!isGraphql && !ideExposed) continue;

      const summary: GraphqlSummary = {
        endpoint: gqlPath,
        available: isGraphql,
        ideExposed,
        introspectionEnabled: false,
        fieldSuggestionsEnabled: false,
        batchQueriesAccepted: false,
        typeCount: 0,
        queryCount: 0,
        mutationCount: 0,
        sensitiveFieldNames: [],
        deprecatedFieldCount: 0,
        serverIndicators: [],
      };
      const serverHeader = String(probe.headers['server'] ?? probe.headers['x-powered-by'] ?? '');
      if (serverHeader) summary.serverIndicators.push(serverHeader.slice(0, 60));

      upsertInventory({
        endpoint: gqlPath,
        methods: ['POST'],
        authRequirement: parsed?.data?.__typename ? 'UNAUTHENTICATED_CONFIRMED' : 'UNKNOWN',
        contentType: 'application/json',
        discoverySource: 'graphql_discovery',
      });

      if (ideExposed) {
        findings.push(makeFinding({
          code: 'GRAPHQL_IDE_EXPOSED',
          category: 'GraphQL Discovery',
          title: 'Public GraphQL IDE (GraphiQL / Playground) is exposed',
          endpoint: gqlPath,
          method: 'POST',
          severity: 'LOW',
          confidence: 'HIGH',
          classification: 'INFORMATIONAL',
          discoverySource: 'graphql_discovery',
          description: `Interactive GraphQL IDE markup detected at ${gqlPath}.`,
          technicalImpact: 'Assists external attackers in exploring GraphQL operations when combined with introspection.',
          reproduction: `Request ${gqlUrl.toString()} -> GraphQL IDE HTML`,
          recommendation: 'Disable GraphiQL/Playground in production deployments.',
          evidence: { endpoint: gqlPath, status: probe.status },
        }));
      }

      // B. Bounded Introspection Check
      if (isGraphql && requestsSent < 70) {
        requestsSent += 1;
        const intro = await safeFetch(gqlUrl.toString(), input.policy, {
          method: 'POST',
          timeoutMs: 5_000,
          maxBytes: 256 * 1024,
          maxRedirects: 1,
          headers: { 'content-type': 'application/json', accept: 'application/json' },
          body: JSON.stringify({
            query: 'query IntrospectionCheck { __schema { queryType { name } mutationType { name } types { name kind fields(includeDeprecated: true) { name isDeprecated } } } }',
          }),
        }).catch(() => null);

        if (intro && intro.status >= 200 && intro.status < 300 && isJsonBody(intro)) {
          try {
            const introJson = JSON.parse(intro.body.toString('utf8')) as {
              data?: {
                __schema?: {
                  queryType?: { name?: string };
                  mutationType?: { name?: string } | null;
                  types?: Array<{ name?: string; fields?: Array<{ name?: string; isDeprecated?: boolean }> }>;
                };
              };
            };
            const schema = introJson.data?.__schema;
            if (schema && Array.isArray(schema.types)) {
              summary.introspectionEnabled = true;
              const userTypes = schema.types.filter((t) => t.name && !t.name.startsWith('__'));
              summary.typeCount = userTypes.length;
              const qType = userTypes.find((t) => t.name === schema.queryType?.name);
              const mType = schema.mutationType?.name ? userTypes.find((t) => t.name === schema.mutationType?.name) : undefined;
              summary.queryCount = qType?.fields?.length ?? 0;
              summary.mutationCount = mType?.fields?.length ?? 0;

              const sensitiveSet = new Set<string>();
              for (const t of userTypes) {
                for (const f of t.fields ?? []) {
                  if (f.isDeprecated) summary.deprecatedFieldCount += 1;
                  if (f.name && SENSITIVE_PROP_RE.test(f.name)) sensitiveSet.add(`${t.name}.${f.name}`);
                }
              }
              summary.sensitiveFieldNames = [...sensitiveSet].slice(0, 20);

              findings.push(makeFinding({
                code: 'GRAPHQL_INTROSPECTION_ENABLED',
                category: 'GraphQL Schema Security',
                title: 'GraphQL schema introspection is enabled without authentication',
                endpoint: gqlPath,
                method: 'POST',
                severity: summary.sensitiveFieldNames.length > 0 ? 'MEDIUM' : 'LOW',
                confidence: 'HIGH',
                classification: 'POTENTIAL',
                discoverySource: 'graphql_introspection',
                description: `GraphQL introspection returned ${summary.typeCount} type(s), ${summary.queryCount} query field(s), and ${summary.mutationCount} mutation(s).${summary.sensitiveFieldNames.length ? ` Sensitive field indicators: ${summary.sensitiveFieldNames.slice(0, 8).join(', ')}.` : ''}`,
                technicalImpact: 'Exposes the full GraphQL schema, including mutations, deprecated fields, and sensitive field names.',
                reproduction: `POST ${gqlUrl.toString()} with __schema introspection query -> HTTP ${intro.status}`,
                recommendation: 'Disable GraphQL introspection in production and enforce field-level authorization on all queries and mutations.',
                evidence: {
                  typeCount: summary.typeCount,
                  queryCount: summary.queryCount,
                  mutationCount: summary.mutationCount,
                  deprecatedFieldCount: summary.deprecatedFieldCount,
                  sensitiveFieldNames: summary.sensitiveFieldNames,
                },
              }));
            }
          } catch { /* ignore */ }
        }
      }

      // C. Field suggestion leakage & error stack-trace disclosure
      if (isGraphql && requestsSent < 72) {
        requestsSent += 1;
        const sugg = await safeFetch(gqlUrl.toString(), input.policy, {
          method: 'POST',
          timeoutMs: 4_000,
          maxBytes: 64 * 1024,
          maxRedirects: 1,
          headers: { 'content-type': 'application/json', accept: 'application/json' },
          body: JSON.stringify({ query: '{ __nonExistentSecurityProbeField }' }),
        }).catch(() => null);
        if (sugg) {
          const suggText = sugg.body.toString('utf8');
          if (/Did you mean/i.test(suggText)) {
            summary.fieldSuggestionsEnabled = true;
            findings.push(makeFinding({
              code: 'GRAPHQL_FIELD_SUGGESTIONS_ENABLED',
              category: 'GraphQL Schema Security',
              title: 'GraphQL field suggestion leakage enabled',
              endpoint: gqlPath,
              method: 'POST',
              severity: 'LOW',
              confidence: 'HIGH',
              classification: 'INFORMATIONAL',
              discoverySource: 'graphql_error_probe',
              description: `GraphQL error response on ${gqlPath} returned "Did you mean ..." field suggestions.`,
              technicalImpact: 'Allows schema enumeration even when introspection is disabled.',
              reproduction: `POST ${gqlUrl.toString()} with unknown field -> response contains "Did you mean"`,
              recommendation: 'Disable GraphQL field suggestions in production error formatters.',
              evidence: { endpoint: gqlPath, status: sugg.status },
            }));
          }
          if (STACK_OR_ERROR_RE.test(suggText) || /"stacktrace"/i.test(suggText)) {
            findings.push(makeFinding({
              code: 'GRAPHQL_ERROR_STACKTRACE_DISCLOSURE',
              category: 'GraphQL Error Security',
              title: 'GraphQL error response leaks internal stack trace or runtime details',
              endpoint: gqlPath,
              method: 'POST',
              severity: 'MEDIUM',
              confidence: 'HIGH',
              classification: 'CONFIRMED',
              discoverySource: 'graphql_error_probe',
              description: `GraphQL error response on ${gqlPath} exposed stack trace or internal implementation signatures.`,
              technicalImpact: 'Reveals internal file paths, dependencies, or resolver structure to unauthenticated callers.',
              reproduction: `POST ${gqlUrl.toString()} with invalid field -> HTTP ${sugg.status} with stacktrace/internal error`,
              recommendation: 'Sanitize GraphQL errors in production (mask extensions.exception.stacktrace and internal database errors).',
              evidence: { endpoint: gqlPath, status: sugg.status },
            }));
          }
        }
      }

      // D. Bounded batch-query & alias check (2 tiny __typename operations only, never DoS)
      if (isGraphql && requestsSent < 74) {
        requestsSent += 1;
        const batch = await safeFetch(gqlUrl.toString(), input.policy, {
          method: 'POST',
          timeoutMs: 4_000,
          maxBytes: 32 * 1024,
          maxRedirects: 1,
          headers: { 'content-type': 'application/json', accept: 'application/json' },
          body: JSON.stringify([{ query: '{ a1: __typename a2: __typename }' }, { query: '{ b1: __typename }' }]),
        }).catch(() => null);
        if (batch && batch.status >= 200 && batch.status < 300 && isJsonBody(batch)) {
          try {
            const arr = JSON.parse(batch.body.toString('utf8')) as unknown;
            if (Array.isArray(arr) && arr.length === 2) {
              summary.batchQueriesAccepted = true;
              findings.push(makeFinding({
                code: 'GRAPHQL_BATCHING_ENABLED',
                category: 'GraphQL Query Security',
                title: 'GraphQL array batching and query aliases are enabled',
                endpoint: gqlPath,
                method: 'POST',
                severity: 'LOW',
                confidence: 'HIGH',
                classification: 'INFORMATIONAL',
                discoverySource: 'graphql_query_probe',
                description: `GraphQL endpoint ${gqlPath} executed batched array queries with aliases.`,
                technicalImpact: 'Without query complexity/depth limits and batch caps, attackers can amplify per-request load or brute-force operations.',
                reproduction: `POST ${gqlUrl.toString()} with 2-element batched query array -> HTTP ${batch.status}`,
                recommendation: 'Enforce maximum query depth, query complexity limits, alias caps, and disable or cap array batching.',
                evidence: { endpoint: gqlPath, batchSizeTested: 2, status: batch.status },
              }));
            }
          } catch { /* ignore */ }
        }
      }

      graphqlResults.push(summary);
    } catch { /* Bounded GraphQL probe failure; continue */ }
  }

  const inventory = [...inventoryMap.values()];
  return {
    discoveryStats: {
      totalEndpoints: inventory.length,
      restEndpoints: inventory.filter((e) => !/graphql|gql/i.test(e.endpoint)).length,
      graphqlEndpoints: graphqlResults.length,
      openApiSpecsFound,
      publicDocsFound,
      deprecatedVersionsFound: deprecatedCount,
    },
    inventory,
    graphqlResults,
    notTestedChecks,
    findings,
    requestsSent,
    coverageNote: 'Automated REST API & GraphQL discovery and unauthenticated/bounded checks ran strictly within the approved host scope using safeFetch.',
    limitationsNote: 'Authenticated IDOR/BOLA and destructive mutations are marked NOT_TESTED unless explicitly configured with authorized synthetic test identities.',
  };
}

/**
 * Phase 7: False-Positive Reduction & Root-Cause Deduplication.
 * Groups repeated passive observations (such as identical DOM sink or header
 * findings across multiple pages) by underlying root cause (`code + title`)
 * while preserving unique endpoint findings.
 */
export function deduplicateFindings(findings: Array<Record<string, unknown>>): Array<Record<string, unknown>> {
  const grouped = new Map<string, Record<string, unknown>>();
  for (const item of findings) {
    const code = String(item.code ?? 'UNKNOWN');
    const title = String(item.title ?? '');
    const endpoint = typeof item.endpoint === 'string' ? item.endpoint : '';
    const isPerEndpointApiFinding = code.startsWith('API_') || code.startsWith('GRAPHQL_') || code === 'SQLI_ERROR_DISCLOSURE' || code === 'XSS_REFLECTION_INDICATOR';
    const key = isPerEndpointApiFinding ? `${code}::${endpoint}` : `${code}::${title}`;

    const existing = grouped.get(key);
    if (!existing) {
      grouped.set(key, {
        ...item,
        id: typeof item.id === 'string' ? item.id : randomUUID(),
        occurrenceCount: 1,
      });
    } else {
      const prevCount = Number(existing.occurrenceCount ?? 1);
      existing.occurrenceCount = prevCount + 1;
      const ev = (existing.evidence && typeof existing.evidence === 'object' ? { ...(existing.evidence as Record<string, unknown>) } : {});
      ev.occurrenceCount = prevCount + 1;
      existing.evidence = ev;
    }
  }
  return [...grouped.values()];
}
