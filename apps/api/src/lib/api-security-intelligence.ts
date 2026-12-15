import type { ScanFinding, ScanModule } from './scan-modules';
import type { WebsiteCrawlReport } from './website-crawler';

/**
 * Derives API and technology intelligence from the crawler's existing,
 * same-origin public-page/resource observations. It makes no additional
 * requests and does not infer that an endpoint is exploitable.
 */
export function apiSecurityIntelligenceModule(report: WebsiteCrawlReport): ScanModule {
  const findings: ScanFinding[] = [];
  const unique = new Map<string, WebsiteCrawlReport['apiDiscovery'][number]>();
  for (const api of report.apiDiscovery) {
    const key = api.resolvedUrl ?? api.endpoint;
    if (!unique.has(key)) unique.set(key, api);
  }
  const apis = [...unique.values()];
  const endpointReviews = apis.map((api) => {
    const methods = api.methods.map((method) => method.toUpperCase());
    const stateChanging = methods.some((method) => ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method));
    const sensitiveResponseFields = api.responseFields.filter((field) => sensitiveFields.test(field));
    const paymentOrOrder = api.category === 'payment' || api.category === 'order' || api.category === 'checkout';
    const potentialImpact = [
      ...(sensitiveResponseFields.length ? ['If access controls are missing, personal or sensitive response data could be exposed.'] : []),
      ...(stateChanging ? ['If authentication or object-level authorization is missing, unauthorized state changes may be possible.'] : []),
      ...(paymentOrOrder ? ['If server-side ownership, price calculation, payment verification, and state transitions are weak, payment or order integrity could be affected.'] : []),
    ];
    return {
      endpoint: api.endpoint,
      resolvedUrl: api.resolvedUrl,
      methods: api.methods,
      category: api.category,
      sourceLocation: { sourceUrl: api.sourceUrl, evidenceSnippet: api.evidenceSnippet },
      observedAuthIndicators: api.authIndicators,
      requestFields: api.requestFields,
      responseFields: api.responseFields,
      potentialImpact: potentialImpact.length ? potentialImpact : ['No concrete impact can be inferred from the public source reference alone; review implementation and access policy.'],
      verificationStatus: 'NOT_VERIFIED_STATIC_REFERENCE_ONLY',
    };
  });
  const mutationMethods = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
  const sensitiveFields = /^(?:email|phone|phone_number|address|date_of_birth|dob|ssn|passport|access_token|refresh_token|password|secret|api_key)$/i;

  const sensitiveResponseApis = apis.filter((api) =>
    api.responseFields.some((field) => sensitiveFields.test(field)) && api.authIndicators.length === 0,
  );
  if (sensitiveResponseApis.length) {
    findings.push({
      code: 'API_SENSITIVE_RESPONSE_AUTH_REVIEW',
      title: 'API references suggest sensitive response fields without visible auth indicators',
      severity: 'MEDIUM',
      confidence: 'observed',
      description: `${sensitiveResponseApis.length} discovered API reference(s) mention potentially sensitive response fields without an authentication indicator in the public source. Authentication may be applied server-side and was not tested.`,
      recommendation: 'Review each endpoint for authentication and object-level authorization. Return only fields required by the caller and enforce access controls on every request.',
      evidence: { endpoints: sensitiveResponseApis.slice(0, 20).map((api) => ({ endpoint: api.endpoint, category: api.category, responseFields: api.responseFields, sourceUrl: api.sourceUrl })) },
    });
  }

  const mutatingApisWithoutVisibleAuth = apis.filter((api) =>
    api.methods.some((method) => mutationMethods.has(method.toUpperCase())) && api.authIndicators.length === 0,
  );
  if (mutatingApisWithoutVisibleAuth.length) {
    findings.push({
      code: 'API_MUTATION_AUTH_REVIEW',
      title: 'State-changing API references need authorization review',
      severity: 'LOW',
      confidence: 'observed',
      description: `${mutatingApisWithoutVisibleAuth.length} discovered API reference(s) include a state-changing HTTP method but no visible authentication indicator in the frontend reference. This does not establish missing server-side authorization.`,
      recommendation: 'Verify authentication, CSRF protection where cookie sessions are used, and resource-level authorization on every state-changing endpoint.',
      evidence: { endpoints: mutatingApisWithoutVisibleAuth.slice(0, 20).map((api) => ({ endpoint: api.endpoint, methods: api.methods, category: api.category, sourceUrl: api.sourceUrl })) },
    });
  }

  const adminApis = apis.filter((api) => /admin|internal|debug|actuator|swagger|openapi/i.test(api.endpoint));
  if (adminApis.length) {
    findings.push({
      code: 'API_ADMIN_OR_INTERNAL_ROUTE_REFERENCE',
      title: 'Admin/internal API route referenced in public resources',
      severity: 'INFORMATIONAL',
      confidence: 'observed',
      description: `${adminApis.length} API reference(s) contain admin/internal/debug/documentation route keywords. The scanner did not request these routes or test access controls.`,
      recommendation: 'Confirm these routes are intentionally exposed and protected by server-side authorization; disable debug endpoints in production.',
      evidence: { endpoints: adminApis.slice(0, 20).map((api) => ({ endpoint: api.endpoint, category: api.category, sourceUrl: api.sourceUrl })) },
    });
  }

  const resources = report.inspectedResources.map((resource) => resource.url);
  const fingerprints = [
    { name: 'Next.js', pattern: /(?:_next\/static|next\/dist)/i },
    { name: 'React', pattern: /(?:react(?:-dom)?(?:\.production)?(?:\.min)?\.js|react\.js)/i },
    { name: 'Vue', pattern: /(?:vue(?:\.runtime)?(?:\.global)?(?:\.prod)?\.js)/i },
    { name: 'Angular', pattern: /(?:angular(?:\.min)?\.js|runtime\.[\da-f]+\.js)/i },
    { name: 'jQuery', pattern: /jquery(?:-[\d.]+)?(?:\.min)?\.js/i },
    { name: 'Bootstrap', pattern: /bootstrap(?:-[\d.]+)?(?:\.min)?\.(?:js|css)/i },
    { name: 'WordPress', pattern: /wp-content\/(?:themes|plugins)\//i },
  ];
  const technologies = fingerprints.filter((item) => resources.some((url) => item.pattern.test(url))).map((item) => item.name);

  findings.push({
    code: 'API_ENDPOINT_INVENTORY',
    title: 'Public API endpoint inventory generated',
    severity: 'INFORMATIONAL',
    confidence: 'observed',
    description: `${apis.length} unique API reference(s) were extracted from public HTML/JavaScript during the bounded crawl. Endpoint discovery is not an authorization or vulnerability test.`,
    recommendation: 'Use this inventory during a code review to confirm authentication, authorization, input validation, rate limits, and data minimization for each endpoint.',
    evidence: { endpointCount: apis.length, categories: apis.reduce<Record<string, number>>((acc, api) => { acc[api.category] = (acc[api.category] ?? 0) + 1; return acc; }, {}) },
  });

  return {
    module: 'api_security_intelligence',
    summary: `${apis.length} API reference(s), ${technologies.length} technology fingerprint(s), ${findings.length} review indicator(s)`,
    findings,
    data: {
      apiEndpoints: apis.slice(0, 100),
      endpointSecurityReviews: endpointReviews.slice(0, 100),
      apiEndpointCount: apis.length,
      technologies,
      inspectedResourceCount: report.inspectedResources.length,
      crawlerStats: report.stats,
      scope: 'Derived from already inspected public resources; no extra requests, credentials, endpoint invocation, or authorization bypass attempts.',
    },
  };
}
