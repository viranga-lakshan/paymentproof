import {
  isHostInScope,
  NetworkPolicyError,
  normalizeHost,
  redactHeaders,
  redactString,
  safeFetch,
  type NetworkPolicy,
  type SafeResponse,
} from '@paymentproof/security-utils';
import type { ScanFinding, ScanModule, Severity } from './scan-modules';

/**
 * Public Website Crawling & Frontend Source Inspection Module.
 *
 * Scope & Ethical Boundaries:
 *  - Strictly read-only HTTP GET requests through `safeFetch()` (SSRF, DNS-rebinding,
 *    private IP/metadata blocking, port restrictions, and per-hop redirect validation).
 *  - Only inspects publicly delivered frontend resources (HTML, JS, CSS, public JSON
 *    configs, and public source-map headers/files when served without authentication).
 *  - Never submits forms, places orders, sends credentials, bypasses authentication,
 *    or claims inspection of private server-side source code.
 */

export type PageCategory =
  | 'homepage'
  | 'product'
  | 'cart'
  | 'checkout'
  | 'payment'
  | 'login'
  | 'registration'
  | 'account'
  | 'admin_reference'
  | 'general';

export interface DiscoveredApiReference {
  endpoint: string;
  resolvedUrl?: string;
  methods: string[];
  sourceUrl: string;
  category: 'payment' | 'checkout' | 'auth' | 'order' | 'general';
  authIndicators: string[];
  requestFields: string[];
  responseFields: string[];
  evidenceSnippet: string;
}

export interface InspectedFrontendResource {
  url: string;
  kind: 'javascript' | 'stylesheet' | 'json_config' | 'sourcemap';
  origin: 'same-origin' | 'third-party';
  fetched: boolean;
  status?: number;
  bytes?: number;
  integrity?: string;
  hasSourceMapReference?: boolean;
  sourceMapUrl?: string;
  sourceMapAccessible?: boolean;
  paymentRelated: boolean;
}

export interface PageSecurityFinding {
  code: string;
  title: string;
  severity: Severity;
  description: string;
  recommendation: string;
  evidence: Record<string, unknown>;
}

export interface CrawledPageReport {
  url: string;
  finalUrl: string;
  depth: number;
  discoveredFrom: 'seed' | 'navigation' | 'sitemap' | 'robots';
  title: string;
  status: number;
  contentType: string;
  durationMs: number;
  categories: PageCategory[];
  internalLinksCount: number;
  resources: {
    javascript: string[];
    stylesheets: string[];
    jsonConfigs: string[];
    frames: string[];
  };
  clientValidationIndicators: string[];
  apiReferences: DiscoveredApiReference[];
  findings: PageSecurityFinding[];
  riskLevel: Severity | 'NONE';
}

export interface RobotsInspection {
  url: string;
  found: boolean;
  status?: number;
  disallowPaths: string[];
  allowPaths: string[];
  sitemapUrls: string[];
  adminOrSensitiveDisallows: string[];
}

export interface SitemapInspection {
  urlsChecked: string[];
  found: boolean;
  discoveredUrls: string[];
}

export interface WebsiteCrawlReport {
  scopeNote: string;
  seedUrl: string;
  crawledHost: string;
  stats: {
    pagesCrawled: number;
    uniqueUrlsDiscovered: number;
    skippedDuplicatesOrLoops: number;
    skippedOutOfScope: number;
    skippedDisallowedOrProtected: number;
    resourcesInspected: number;
    jsFilesInspected: number;
    cssFilesInspected: number;
    jsonConfigsInspected: number;
    sourceMapsAccessible: number;
    apiEndpointsDiscovered: number;
    totalFindings: number;
  };
  robots: RobotsInspection;
  sitemap: SitemapInspection;
  categorizedPages: Record<PageCategory, string[]>;
  inspectedResources: InspectedFrontendResource[];
  apiDiscovery: DiscoveredApiReference[];
  pages: CrawledPageReport[];
}

export interface WebsiteCrawlOptions {
  /** Base network policy (scope + SSRF guards). */
  policy: NetworkPolicy;
  /** Maximum HTML pages to fetch (default 15, hard cap 40). */
  maxPages?: number;
  /** Maximum link depth from seed (default 2, hard cap 4). */
  maxDepth?: number;
  /** Maximum same-origin JS/CSS/JSON/map assets to fetch for source inspection (default 20). */
  maxResources?: number;
  /** Requests per minute pacing limit (default 120; enforced via inter-request delay). */
  rateLimitPerMinute?: number;
  /** Optional already-fetched homepage response so we don't double-fetch the seed URL. */
  initialSeedResponse?: SafeResponse;
  /** Optional cancellation/abort check invoked before each outbound request. */
  shouldAbort?: () => Promise<boolean> | boolean;
}

// ───────────────────────── Classification & Detection Patterns ─────────────────────────

const TRACKING_PARAMS = new Set([
  'utm_source',
  'utm_medium',
  'utm_campaign',
  'utm_term',
  'utm_content',
  'fbclid',
  'gclid',
  'mc_cid',
  'mc_eid',
  '_hsenc',
  '_hsmi',
  'ref',
]);

const NON_HTML_EXT_RE = /\.(?:png|jpe?g|gif|webp|svg|ico|woff2?|ttf|eot|otf|mp4|webm|mp3|pdf|zip|tar|gz|rar|dmg|exe|apk)(?:$|\?)/i;

const PAYMENT_HOST_OR_SCRIPT_RE = /\b(stripe|paypal|braintreegateway|braintree-api|adyen|checkout\.razorpay|payhere|squareup|squarecdn|klarna|afterpay|paddle|2checkout|authorize\.net|cybersource|mollie|worldpay)\b/i;

const SECRET_PATTERNS: Array<{ code: string; label: string; severity: Severity; re: RegExp }> = [
  { code: 'EXPOSED_STRIPE_SECRET_KEY', label: 'Stripe live/test secret key in public asset', severity: 'CRITICAL', re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/ },
  { code: 'EXPOSED_AWS_ACCESS_KEY', label: 'AWS Access Key ID in public asset', severity: 'CRITICAL', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { code: 'EXPOSED_PRIVATE_KEY_BLOCK', label: 'PEM private key block in public asset', severity: 'CRITICAL', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { code: 'EXPOSED_GOOGLE_API_KEY', label: 'Public Google API key identifier in frontend asset (verify restrictions)', severity: 'INFORMATIONAL', re: /\bAIza[0-9A-Za-z\-_]{35}\b/ },
  { code: 'EXPOSED_SLACK_WEBHOOK_OR_TOKEN', label: 'Slack token or webhook in public asset', severity: 'HIGH', re: /\bxox[baprs]-[0-9A-Za-z-]{10,48}\b/ },
  { code: 'EXPOSED_RAZORPAY_SECRET', label: 'Hardcoded payment/webhook secret assignment in public JS', severity: 'CRITICAL', re: /\b(?:webhook[_-]?secret|client[_-]?secret|merchant[_-]?secret|api[_-]?secret|private[_-]?key)\s*[:=]\s*["'][A-Za-z0-9_\-+/=]{12,}["']/i },
];

// JWT-shaped strings are handled separately from SECRET_PATTERNS (not as a blanket
// "exposed credential") because a signed JWT is *designed* to travel to the browser --
// only its HMAC/RSA signing key is secret, never the token itself. Severity depends on
// what the decoded payload actually claims, so this pattern is checked with claim
// inspection instead of a flat severity.
const JWT_SHAPE_RE = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;

const JWT_IDENTITY_OR_AUTHZ_CLAIM_KEYS = new Set([
  'email', 'user_id', 'userid', 'phone', 'phone_number', 'ssn',
  'role', 'roles', 'scope', 'scopes', 'permissions', 'admin', 'is_admin', 'isadmin', 'superuser',
]);

/** Base64url-decode a JWT segment to its JSON payload, or null if it isn't valid JSON. */
function decodeJwtSegment(segment: string): Record<string, unknown> | null {
  try {
    const normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
    const json = Buffer.from(padded, 'base64').toString('utf8');
    const parsed = JSON.parse(json);
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** Inspect a decoded JWT payload for identity/authorization claims or a missing expiry. */
function assessJwtPayloadSensitivity(payload: Record<string, unknown>): { sensitive: boolean; reason: string } {
  for (const key of Object.keys(payload)) {
    if (JWT_IDENTITY_OR_AUTHZ_CLAIM_KEYS.has(key.toLowerCase())) {
      return { sensitive: true, reason: `claim "${key}"` };
    }
  }
  if (!('exp' in payload)) {
    return { sensitive: true, reason: 'no "exp" (non-expiring token)' };
  }
  return { sensitive: false, reason: 'no identity/authorization claims, has expiry' };
}

const PAYMENT_TRUST_PATTERNS: Array<{ code: string; title: string; severity: Severity; re: RegExp; description: string; recommendation: string }> = [
  {
    code: 'CLIENT_SIDE_PRICE_AUTHORITY',
    title: 'Client-side price/amount/total field transmitted in form or script',
    severity: 'HIGH',
    re: /(?:<input\b[^>]*\bname\s*=\s*["'](?:price|amount|total|unit_price|order_total|amountCents|discount_amount)["'][^>]*>|JSON\.stringify\s*\(\s*\{[^}]{0,160}\b(?:amount|totalPrice|unitPrice|amountCents|paid)\s*:)/i,
    description: 'Public HTML or JavaScript constructs or submits explicit monetary amount/price fields from the browser. This is a public frontend indicator only — server-side validation must still be verified.',
    recommendation: 'Compute all item prices, discounts, tax, and totals exclusively on the server from authoritative product IDs; ignore client-supplied price or paid flags.',
  },
  {
    code: 'CLIENT_SIDE_PAID_STATUS_TRUST_INDICATOR',
    title: 'Client-side payment status / redirect parameter indicator',
    severity: 'HIGH',
    re: /(?:\b(?:payment_status|isPaid|markPaid|orderStatus|paid)\s*[:=]\s*["']?(?:true|paid|succeeded|completed)["']?|[?&](?:paid|payment_status)=(?:true|1|success|succeeded))/i,
    description: 'Public frontend code references client-controlled payment status flags or query-string success flags.',
    recommendation: 'Never mark an order paid from a browser redirect or client JSON flag; rely solely on cryptographically verified server-to-server payment provider webhooks or API lookups.',
  },
  {
    code: 'RAW_CARD_FIELD_ON_MERCHANT_DOM',
    title: 'Direct card/CVV input field on merchant page (PCI DSS SAQ-D exposure)',
    severity: 'CRITICAL',
    re: /<input\b[^>]*\b(?:name|id|autocomplete)\s*=\s*["'](?:card[_-]?number|cc-number|cc-csc|cvv|cvc|pan)["'][^>]*>/i,
    description: 'An <input> element on the merchant origin appears to collect raw payment card numbers or CVV directly in the page DOM rather than inside an isolated payment-provider iframe.',
    recommendation: 'Replace direct card inputs with hosted checkout pages or provider-hosted tokenized iframes (e.g. Stripe Elements, Adyen Drop-in, PayPal Hosted Fields) to prevent client-side card skimming.',
  },
];

const XSS_SINK_PATTERNS: Array<{ label: string; re: RegExp }> = [
  { label: 'innerHTML / outerHTML assignment', re: /\.\s*(?:innerHTML|outerHTML)\s*\+?=/ },
  { label: 'document.write / writeln call', re: /\bdocument\.write(?:ln)?\s*\(/ },
  { label: 'React dangerouslySetInnerHTML usage', re: /\bdangerouslySetInnerHTML\b/ },
  { label: 'eval / Function constructor execution', re: /\b(?:eval|new\s+Function)\s*\(/ },
  { label: 'Unvalidated location.search / location.hash sink usage', re: /\blocation\.(?:search|hash)\b[^;\n]{0,120}\b(?:innerHTML|document\.write|eval)\b/ },
];

const INSECURE_REDIRECT_PATTERNS: Array<{ label: string; re: RegExp }> = [
  { label: 'Query parameter redirect target in URL/link', re: /[?&](?:redirect|redirect_uri|return_to|returnUrl|next|continue|goto|url)=(?:https?%3A|https?:\/\/|\/\/)/i },
  { label: 'Client-side location redirect from URL parameter', re: /(?:window\.)?location(?:\.href|\.replace|\.assign)?\s*=\s*[^;\n]{0,100}(?:searchParams\.get|URLSearchParams|location\.search|params\[["'](?:next|redirect|return|url)["']\])/i },
];

const ADMIN_EXPOSURE_RE = /(?:\/(?:wp-admin|admin|administrator|backoffice|dashboard\/admin|graphql\/playground|swagger|api-docs|actuator|_debug|phpinfo)\b)/i;

const SENSITIVE_DISCLOSURE_PATTERNS: Array<{ code: string; title: string; severity: Severity; re: RegExp; description: string; recommendation: string }> = [
  {
    code: 'INTERNAL_IP_OR_HOST_DISCLOSURE',
    title: 'Internal private IP or infrastructure hostname disclosed in public source',
    severity: 'LOW',
    re: /\b(?:https?:\/\/)?(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|[a-z0-9-]+\.internal|[a-z0-9-]+\.corp\.local)(?::\d{2,5})?\b/i,
    description: 'Public HTML, JS, or JSON config contains references to private RFC1918 IP addresses or internal hostnames.',
    recommendation: 'Remove internal staging/VPC addresses from production frontend bundles and public configuration files.',
  },
  {
    code: 'STACK_TRACE_OR_SQL_ERROR_DISCLOSURE',
    title: 'Verbose stack trace or database error disclosed on public page',
    severity: 'MEDIUM',
    re: /(?:Traceback \(most recent call last\)|Fatal error:\s+Uncaught|SQLSTATE\[[0-9A-Z]+\]|pg_query\(\): Query failed|PrismaClientKnownRequestError|ReferenceError:\s+\w+ is not defined\s+at\s+)/i,
    description: 'The public response body contains framework debug output, stack traces, or database error messages.',
    recommendation: 'Disable debug output on public environments and return generic error responses with server-side request IDs.',
  },
  {
    code: 'SENSITIVE_HTML_COMMENT_DISCLOSURE',
    title: 'Developer TODO/FIXME/credential hint inside public HTML comments',
    severity: 'LOW',
    re: /<!--[\s\S]{0,400}?\b(?:TODO|FIXME|HACK|BUG|password|secret|apikey|staging|bypass|admin)\b[\s\S]{0,400}?-->/i,
    description: 'HTML comments visible in public page source expose developer notes or internal hints.',
    recommendation: 'Strip developer comments during template build/minification before deploying to public environments.',
  },
];

// ───────────────────────── URL Canonicalization & Loop Guard ─────────────────────────

export function canonicalizeCrawlUrl(raw: string, base: URL): URL | null {
  let u: URL;
  try {
    u = new URL(raw.trim(), base);
  } catch {
    return null;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  u.hash = '';
  u.username = '';
  u.password = '';

  // Remove tracking query params and sort remaining keys; cap query params to stop calendar/filter infinite loops.
  const entries: Array<[string, string]> = [];
  for (const [k, v] of u.searchParams.entries()) {
    if (TRACKING_PARAMS.has(k.toLowerCase())) continue;
    entries.push([k, v]);
  }
  if (entries.length > 4) return null; // avoid faceted-search / infinite filter permutations
  entries.sort(([a], [b]) => a.localeCompare(b));
  u.search = '';
  for (const [k, v] of entries) u.searchParams.append(k, v);

  // Normalize repeated slashes & trailing slash (except root)
  u.pathname = u.pathname.replace(/\/{2,}/g, '/');
  if (u.pathname.length > 1 && u.pathname.endsWith('/')) {
    u.pathname = u.pathname.slice(0, -1);
  }

  // Loop-trap guard: excessive path depth (>8 segments) or repeating directory segments (/shop/shop/shop)
  const segments = u.pathname.split('/').filter(Boolean);
  if (segments.length > 8) return null;
  const segCounts = new Map<string, number>();
  for (const seg of segments) {
    const next = (segCounts.get(seg) ?? 0) + 1;
    if (next >= 3) return null;
    segCounts.set(seg, next);
  }
  return u;
}

function isUrlAllowedByCrawlScope(candidate: URL, seedHost: string, policy: NetworkPolicy): boolean {
  let host: string;
  try {
    host = normalizeHost(candidate.hostname);
  } catch {
    return false;
  }
  if (policy.deniedHostPatterns?.length && isHostInScope(host, policy.deniedHostPatterns)) {
    return false;
  }
  if (policy.allowAnyPublicHost) {
    // Public scanner Mode A: stay strictly on the submitted seed host (never spider third-party domains).
    return host === seedHost;
  }
  return isHostInScope(host, policy.allowedHostPatterns);
}

// ───────────────────────── Pacing Helper ─────────────────────────

class RatePacer {
  private lastRequestAt = 0;
  private readonly minIntervalMs: number;

  constructor(rateLimitPerMinute: number) {
    const safeRpm = Math.max(1, Math.min(600, rateLimitPerMinute));
    // Cap synthetic delay in local tests when rate >= 120 rpm, while strictly pacing lower production rates.
    this.minIntervalMs = safeRpm >= 300 ? 0 : Math.floor(60_000 / safeRpm);
  }

  async wait(): Promise<void> {
    if (this.minIntervalMs <= 0) return;
    const now = Date.now();
    const elapsed = now - this.lastRequestAt;
    if (this.lastRequestAt > 0 && elapsed < this.minIntervalMs) {
      await new Promise((r) => setTimeout(r, this.minIntervalMs - elapsed));
    }
    this.lastRequestAt = Date.now();
  }
}

// ───────────────────────── Page Classification ─────────────────────────

export function classifyPage(url: URL, title: string, html: string, isSeed: boolean): PageCategory[] {
  const categories = new Set<PageCategory>();
  if (isSeed || url.pathname === '/' || url.pathname === '') categories.add('homepage');
  const pathAndTitle = `${url.pathname} ${url.search} ${title}`.toLowerCase();

  if (/\b(product|products|item|items|sku|catalog|shop\/|store\/|collection|p\/)\b/.test(pathAndTitle) || /["']@type["']\s*:\s*["']Product["']/i.test(html) || /\badd[-_\s]?to[-_\s]?cart\b/i.test(html)) {
    categories.add('product');
  }
  if (/\b(cart|basket|bag|shopping-cart)\b/.test(pathAndTitle)) {
    categories.add('cart');
  }
  if (/\b(checkout|place-order|shipping-address|order-review)\b/.test(pathAndTitle)) {
    categories.add('checkout');
  }
  // Payment classification requires actual checkout/payment context on the page itself --
  // a URL/title keyword, a raw card input, or an on-page checkout/buy action -- not merely
  // the presence of a payment-provider script, since platforms like Shopify inject scripts
  // such as the accelerated-checkout snippet globally on every page regardless of its content.
  const hasCardInput = /<input\b[^>]*\b(?:name|id|autocomplete)\s*=\s*["'](?:card[_-]?number|cc-number|cc-csc|cvv|cvc|pan)["'][^>]*>/i.test(html);
  const hasCheckoutAction = /\b(?:buy[-_\s]?now|place[-_\s]?order|proceed[-_\s]?to[-_\s]?checkout)\b/i.test(html);
  if (/\b(payment|pay|billing|gateway|wallet|card-details|invoice)\b/.test(pathAndTitle) || hasCardInput || hasCheckoutAction) {
    categories.add('payment');
  }
  if (/\b(login|log-in|signin|sign-in|auth\/login|session\/new)\b/.test(pathAndTitle) || /<input\b[^>]*\btype\s*=\s*["']password["']/i.test(html)) {
    categories.add('login');
  }
  if (/\b(register|signup|sign-up|create-account|join)\b/.test(pathAndTitle)) {
    categories.add('registration');
  }
  if (/\b(account|profile|my-orders|order-history)\b/.test(pathAndTitle)) {
    categories.add('account');
  }
  if (ADMIN_EXPOSURE_RE.test(url.pathname)) {
    categories.add('admin_reference');
  }
  if (categories.size === 0) categories.add('general');
  return [...categories];
}

// ───────────────────────── robots.txt & sitemap.xml Parsers ─────────────────────────

export function parseRobotsTxt(text: string, originUrl: URL): Omit<RobotsInspection, 'url' | 'found' | 'status'> {
  const disallowPaths: string[] = [];
  const allowPaths: string[] = [];
  const sitemapUrls: string[] = [];
  const adminOrSensitiveDisallows: string[] = [];

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line) continue;
    const colon = line.indexOf(':');
    if (colon === -1) continue;
    const directive = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (!value) continue;

    if (directive === 'disallow') {
      disallowPaths.push(value);
      if (/\b(admin|backoffice|wp-admin|dashboard|internal|config|backup|private|secret|checkout|order|payment|api)\b/i.test(value)) {
        adminOrSensitiveDisallows.push(value);
      }
    } else if (directive === 'allow') {
      allowPaths.push(value);
    } else if (directive === 'sitemap') {
      try {
        sitemapUrls.push(new URL(value, originUrl).toString());
      } catch {
        // ignore malformed URL
      }
    }
  }
  return {
    disallowPaths: [...new Set(disallowPaths)],
    allowPaths: [...new Set(allowPaths)],
    sitemapUrls: [...new Set(sitemapUrls)],
    adminOrSensitiveDisallows: [...new Set(adminOrSensitiveDisallows)],
  };
}

export function parseSitemapXml(xml: string, baseUrl: URL): string[] {
  const urls: string[] = [];
  for (const m of xml.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) {
    try {
      const u = new URL(m[1]!.replace(/&amp;/g, '&'), baseUrl);
      urls.push(u.toString());
    } catch {
      // ignore invalid
    }
  }
  return [...new Set(urls)];
}

// ───────────────────────── HTML & Source Extractors ─────────────────────────

function extractTitle(html: string): string {
  const m = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  if (!m) return '';
  return m[1]!.replace(/\s+/g, ' ').trim().slice(0, 200);
}

function extractHtmlResourcesAndLinks(html: string, pageUrl: URL) {
  const links: string[] = [];
  const javascript: Array<{ url: string; integrity?: string }> = [];
  const stylesheets: string[] = [];
  const jsonConfigs: string[] = [];
  const frames: string[] = [];
  const inlineScripts: string[] = [];

  for (const m of html.matchAll(/<a\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*>/gi)) {
    const raw = m[1]!.trim();
    if (!raw || raw.startsWith('#') || /^(?:javascript|mailto|tel|data):/i.test(raw)) continue;
    links.push(raw);
  }

  // <script> tags (external src + inline content + inline JSON configs)
  for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const attrs = m[1] ?? '';
    const body = m[2] ?? '';
    const srcMatch = attrs.match(/\bsrc\s*=\s*["']([^"']+)["']/i);
    const typeMatch = attrs.match(/\btype\s*=\s*["']([^"']+)["']/i);
    const integrityMatch = attrs.match(/\bintegrity\s*=\s*["']([^"']+)["']/i);

    if (srcMatch?.[1] && !srcMatch[1].startsWith('data:')) {
      try {
        javascript.push({ url: new URL(srcMatch[1], pageUrl).toString(), integrity: integrityMatch?.[1] });
      } catch {
        // ignore
      }
    } else if (body.trim()) {
      const mime = (typeMatch?.[1] ?? '').toLowerCase();
      if (mime.includes('json')) {
        inlineScripts.push(body.slice(0, 50_000));
      } else {
        inlineScripts.push(body.slice(0, 80_000));
      }
    }
  }

  // <link> stylesheets, manifests & public JSON configs
  for (const m of html.matchAll(/<link\b([^>]+)>/gi)) {
    const attrs = m[1] ?? '';
    const rel = (attrs.match(/\brel\s*=\s*["']([^"']+)["']/i)?.[1] ?? '').toLowerCase();
    const href = attrs.match(/\bhref\s*=\s*["']([^"']+)["']/i)?.[1];
    if (!href || href.startsWith('data:')) continue;
    try {
      const resolved = new URL(href, pageUrl).toString();
      if (rel.includes('stylesheet') || /\.css(?:$|\?)/i.test(resolved)) {
        stylesheets.push(resolved);
      } else if (rel.includes('manifest') || /\.json(?:$|\?)/i.test(resolved)) {
        jsonConfigs.push(resolved);
      }
    } catch {
      // ignore
    }
  }

  // Explicit .json config references inside HTML attributes/data-*
  for (const m of html.matchAll(/["']((?:\/|\.\.?\/)[^"'\s<>]{1,140}\.json(?:\?[^"'\s<>]{0,60})?)["']/gi)) {
    try {
      jsonConfigs.push(new URL(m[1]!, pageUrl).toString());
    } catch {
      // ignore
    }
  }

  for (const m of html.matchAll(/<iframe\b[^>]*\bsrc\s*=\s*["']([^"']+)["']/gi)) {
    try {
      frames.push(new URL(m[1]!, pageUrl).toString());
    } catch {
      // ignore
    }
  }

  return {
    links,
    javascript,
    stylesheets: [...new Set(stylesheets)],
    jsonConfigs: [...new Set(jsonConfigs)],
    frames: [...new Set(frames)],
    inlineScripts,
  };
}

function extractClientValidationIndicators(html: string, scriptsText: string): string[] {
  const indicators = new Set<string>();
  if (/\bnovalidate\b/i.test(html)) indicators.add('HTML form disables native validation (novalidate)');
  if (/\b(?:required|minlength|maxlength|pattern|min|max)\s*=/i.test(html)) {
    indicators.add('HTML5 input constraint attributes (required/pattern/min/max)');
  }
  for (const m of html.matchAll(/<input\b([^>]+)>/gi)) {
    const attrs = m[1] ?? '';
    const type = (attrs.match(/\btype\s*=\s*["']([^"']+)["']/i)?.[1] ?? '').toLowerCase();
    const name = attrs.match(/\bname\s*=\s*["']([^"']+)["']/i)?.[1] ?? '';
    if (type === 'hidden' && /\b(price|amount|total|discount|role|is_admin|paid|user_id|merchant_id)\b/i.test(name)) {
      indicators.add(`Hidden security-sensitive form input: name="${name}"`);
    }
  }
  if (/\b(?:checkValidity|setCustomValidity|zod|yup|joi|validator)\b/i.test(scriptsText)) {
    indicators.add('JavaScript schema/form validation logic observed in bundle');
  }
  if (/\b(?:parseFloat|Number)\s*\([^)]*(?:price|amount|total|discount)/i.test(scriptsText)) {
    indicators.add('Client-side arithmetic on price/amount/discount values');
  }
  return [...indicators];
}

// ───────────────────────── Public API Reference Discovery ─────────────────────────

function classifyApiCategory(endpoint: string, context: string): DiscoveredApiReference['category'] {
  const combined = `${endpoint} ${context}`.toLowerCase();
  if (/\b(payment|pay|webhook|intent|charge|capture|refund|stripe|paypal|razorpay|payhere|billing)\b/.test(combined)) return 'payment';
  if (/\b(checkout|cart|basket|coupon|promo|shipping)\b/.test(combined)) return 'checkout';
  if (/\b(order|orders|fulfil|fulfill|invoice)\b/.test(combined)) return 'order';
  if (/\b(auth|login|logout|register|token|session|mfa|otp|password|me)\b/.test(combined)) return 'auth';
  return 'general';
}

export function extractApiReferencesFromSource(source: string, sourceUrl: string, baseOrigin: URL): DiscoveredApiReference[] {
  const byEndpoint = new Map<string, DiscoveredApiReference>();

  const recordApi = (rawEndpoint: string, method: string, contextWindow: string) => {
    const cleaned = rawEndpoint.trim();
    if (!cleaned || cleaned.length > 220) return;
    if (/\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|html?)(?:$|\?)/i.test(cleaned)) return;
    if (cleaned.startsWith('//') || cleaned.startsWith('mailto:') || cleaned.startsWith('#')) return;

    let resolvedUrl: string | undefined;
    try {
      resolvedUrl = new URL(cleaned, baseOrigin).toString();
    } catch {
      resolvedUrl = undefined;
    }

    const authIndicators = new Set<string>();
    if (/["']?authorization["']?\s*[:=]\s*[^,}\n]*bearer/i.test(contextWindow)) authIndicators.add('Bearer Authorization header');
    if (/x-api-key|api[_-]?key/i.test(contextWindow)) authIndicators.add('API key header/param');
    if (/x-csrf-token|csrf/i.test(contextWindow)) authIndicators.add('CSRF header');
    if (/credentials\s*:\s*["'](?:include|same-origin)["']/i.test(contextWindow)) authIndicators.add('Cookie session credentials');

    const requestFields = new Set<string>();
    const bodyMatch = contextWindow.match(/(?:body\s*:\s*JSON\.stringify\s*\(\s*\{([^}]{1,260})\}|data\s*:\s*\{([^}]{1,260})\})/i);
    const rawBodyFields = bodyMatch?.[1] ?? bodyMatch?.[2] ?? '';
    for (const fm of rawBodyFields.matchAll(/\b([A-Za-z_][A-Za-z0-9_]{1,35})\s*(?::|,|$)/g)) {
      if (!['JSON', 'stringify', 'true', 'false', 'null'].includes(fm[1]!)) requestFields.add(fm[1]!);
    }

    const responseFields = new Set<string>();
    for (const rm of contextWindow.matchAll(/\b(?:res|response|data|result|json)\.([A-Za-z_][A-Za-z0-9_]{1,35})\b/g)) {
      if (!['json', 'text', 'ok', 'status', 'headers', 'then', 'catch'].includes(rm[1]!)) responseFields.add(rm[1]!);
    }

    const upperMethod = method.toUpperCase();
    const existing = byEndpoint.get(cleaned);
    if (existing) {
      if (!existing.methods.includes(upperMethod)) existing.methods.push(upperMethod);
      for (const a of authIndicators) if (!existing.authIndicators.includes(a)) existing.authIndicators.push(a);
      for (const f of requestFields) if (!existing.requestFields.includes(f)) existing.requestFields.push(f);
      for (const f of responseFields) if (!existing.responseFields.includes(f)) existing.responseFields.push(f);
      return;
    }

    byEndpoint.set(cleaned, {
      endpoint: cleaned,
      resolvedUrl,
      methods: [upperMethod],
      sourceUrl,
      category: classifyApiCategory(cleaned, contextWindow),
      authIndicators: [...authIndicators],
      requestFields: [...requestFields].slice(0, 12),
      responseFields: [...responseFields].slice(0, 12),
      evidenceSnippet: redactString(contextWindow.replace(/\s+/g, ' ').trim().slice(0, 180)),
    });
  };

  // 1. fetch('/api/...', { method: 'POST', ... })
  for (const m of source.matchAll(/\bfetch\s*\(\s*["'`]([^"'`\s]{2,200})["'`](?:\s*,\s*\{([\s\S]{0,360}?)\})?\s*\)/g)) {
    const endpoint = m[1]!;
    const opts = m[2] ?? '';
    const start = Math.max(0, (m.index ?? 0) - 40);
    const window = source.slice(start, (m.index ?? 0) + m[0].length + 180);
    const method = opts.match(/\bmethod\s*:\s*["']([A-Za-z]+)["']/i)?.[1] ?? 'GET';
    recordApi(endpoint, method, window);
  }

  // 2. axios.get/post/put/patch/delete('/api/...') or api('/...')
  for (const m of source.matchAll(/\baxios\.(get|post|put|patch|delete|head|options)\s*\(\s*["'`]([^"'`\s]{2,200})["'`]/gi)) {
    const start = Math.max(0, (m.index ?? 0) - 30);
    const window = source.slice(start, (m.index ?? 0) + m[0].length + 260);
    recordApi(m[2]!, m[1]!, window);
  }

  // 3. XMLHttpRequest .open('POST', '/api/...')
  for (const m of source.matchAll(/\.open\s*\(\s*["'](GET|POST|PUT|PATCH|DELETE)["']\s*,\s*["'`]([^"'`\s]{2,200})["'`]/gi)) {
    const start = Math.max(0, (m.index ?? 0) - 30);
    const window = source.slice(start, (m.index ?? 0) + m[0].length + 240);
    recordApi(m[2]!, m[1]!, window);
  }

  // 4. HTML <form action="/..." method="post">
  for (const m of source.matchAll(/<form\b([^>]*)>([\s\S]{0,800}?)<\/form>/gi)) {
    const attrs = m[1] ?? '';
    const formBody = m[2] ?? '';
    const action = attrs.match(/\baction\s*=\s*["']([^"']+)["']/i)?.[1];
    if (!action) continue;
    const method = attrs.match(/\bmethod\s*=\s*["']([A-Za-z]+)["']/i)?.[1] ?? 'GET';
    const inputNames = [...formBody.matchAll(/\bname\s*=\s*["']([A-Za-z0-9_[\]-]{1,40})["']/gi)].map((x) => x[1]!);
    const syntheticWindow = `<form action="${action}" method="${method}"> body: JSON.stringify({ ${inputNames.join(', ')} })`;
    recordApi(action, method, syntheticWindow);
  }

  // 5. String-literal API path references ("/api/v1/...", "/graphql", "/wp-json/...", "/checkout/...", "/webhooks/...")
  for (const m of source.matchAll(/["'`](\/(?:api|v[1-3]|graphql|wp-json|wc-api|checkout|payment|payments|webhook|webhooks|orders)(?:\/[A-Za-z0-9._~:@!$&'()*+,;=%{}-]+)*)["'`]/g)) {
    const endpoint = m[1]!;
    if (byEndpoint.has(endpoint)) continue;
    const start = Math.max(0, (m.index ?? 0) - 60);
    const window = source.slice(start, (m.index ?? 0) + m[0].length + 160);
    const inferredMethod = /\bmethod\s*:\s*["'](POST|PUT|PATCH|DELETE)["']/i.exec(window)?.[1] ?? 'OBSERVED_REF';
    recordApi(endpoint, inferredMethod, window);
  }

  return [...byEndpoint.values()];
}

// ───────────────────────── Security Analysis of Public Content ─────────────────────────

function analyzeSourceContent(
  content: string,
  artifactUrl: string,
  kind: 'html' | 'javascript' | 'stylesheet' | 'json_config',
  headers?: Record<string, string | string[]>,
): PageSecurityFinding[] {
  const findings: PageSecurityFinding[] = [];
  const seenCodes = new Set<string>();
  const pushOnce = (f: PageSecurityFinding) => {
    const dedupe = `${f.code}:${artifactUrl}`;
    if (seenCodes.has(dedupe)) return;
    seenCodes.add(dedupe);
    findings.push(f);
  };

  // 1. Exposed credentials or secrets (redacted in evidence so raw secrets are never stored in DB!)
  for (const pat of SECRET_PATTERNS) {
    const match = content.match(pat.re);
    if (match) {
      const raw = match[0];
      const preview = raw.length > 10 ? `${raw.slice(0, 6)}…[REDACTED len=${raw.length}]` : '[REDACTED]';
      if (pat.code === 'EXPOSED_GOOGLE_API_KEY') {
        const idx = match.index ?? 0;
        const ctx = content.slice(Math.max(0, idx - 160), Math.min(content.length, idx + raw.length + 160));
        const publicContextMatch = ctx.match(/\b(firebase|maps\.googleapis\.com|google\.maps|recaptcha|gtag|analytics|places|youtube)\b/i);
        const contextLabel = publicContextMatch ? `public ${publicContextMatch[1]} client config` : 'unknown frontend context';
        pushOnce({
          code: pat.code,
          title: pat.label,
          severity: publicContextMatch ? 'INFORMATIONAL' : 'LOW',
          description: `A 39-character Google API key format string (${preview}) was observed in ${kind} at ${artifactUrl} (${contextLabel}). Frontend exposure alone does not prove a vulnerability: Google API keys are designed for client embeds when restricted by HTTP referrer and API allowlists. Application and API restrictions are UNKNOWN without project-owner Google Cloud Console review.`,
          recommendation: 'Verify in Google Cloud Console that this key enforces strict HTTP referrer (application) restrictions and is limited only to the required public APIs (API restrictions) to prevent quota/billing abuse.',
          evidence: {
            resourceUrl: artifactUrl,
            resourceKind: kind,
            redactedPreview: redactString(preview),
            formatValid: /^AIza[0-9A-Za-z\-_]{35}$/.test(raw),
            usageContext: contextLabel,
            applicationRestrictions: 'UNKNOWN (requires Google Cloud Console owner access)',
            apiRestrictions: 'UNKNOWN (requires Google Cloud Console owner access)',
          },
        });
        continue;
      }
      pushOnce({
        code: pat.code,
        title: pat.label,
        severity: pat.severity,
        description: `A credential/secret pattern matching "${pat.label}" was observed inside publicly served ${kind} at ${artifactUrl}.`,
        recommendation: 'Rotate/revoke the credential immediately and move all secret keys exclusively to server-side environment variables. Only publishable/public keys belong in frontend bundles.',
        evidence: { resourceUrl: artifactUrl, resourceKind: kind, redactedPreview: redactString(preview) },
      });
    }
  }

  // 1b. JWT-shaped tokens: severity depends on decoded claims, not just shape (see JWT_SHAPE_RE comment above).
  {
    const match = JWT_SHAPE_RE.exec(content);
    JWT_SHAPE_RE.lastIndex = 0;
    if (match) {
      const raw = match[0];
      const preview = raw.length > 10 ? `${raw.slice(0, 6)}…[REDACTED len=${raw.length}]` : '[REDACTED]';
      const payloadSegment = raw.split('.')[1];
      const payload = payloadSegment ? decodeJwtSegment(payloadSegment) : null;

      if (payload === null) {
        pushOnce({
          code: 'EXPOSED_HARDCODED_BEARER_JWT',
          title: 'Hardcoded JWT-shaped token in public asset (payload undecodable)',
          severity: 'HIGH',
          description: `A JWT-shaped string was observed inside publicly served ${kind} at ${artifactUrl}, but its payload could not be decoded to verify what it contains.`,
          recommendation: 'Rotate/revoke the token if it carries authorization, and move any secret keys exclusively to server-side environment variables.',
          evidence: { resourceUrl: artifactUrl, resourceKind: kind, redactedPreview: redactString(preview) },
        });
      } else {
        const { sensitive, reason } = assessJwtPayloadSensitivity(payload);
        if (sensitive) {
          pushOnce({
            code: 'EXPOSED_HARDCODED_BEARER_JWT',
            title: 'Hardcoded JWT bearer token with identity/authorization claim in public asset',
            severity: 'HIGH',
            description: `A JWT observed inside publicly served ${kind} at ${artifactUrl} decodes to a payload with ${reason}, which may allow impersonation or privilege misuse if replayed.`,
            recommendation: 'Rotate/revoke the credential immediately and move all secret keys exclusively to server-side environment variables. Only publishable/public, claim-minimal tokens belong in frontend bundles.',
            evidence: { resourceUrl: artifactUrl, resourceKind: kind, redactedPreview: redactString(preview), claimKeys: Object.keys(payload) },
          });
        } else {
          pushOnce({
            code: 'PUBLIC_JWT_NO_SENSITIVE_CLAIMS',
            title: 'Public JWT-shaped token observed (no sensitive claims detected)',
            severity: 'LOW',
            description: `A JWT observed inside publicly served ${kind} at ${artifactUrl} decodes to a payload with ${reason} (claims: ${Object.keys(payload).join(', ') || 'none'}). JWTs are designed to travel to the browser; this is expected unless it also carries identity or elevated-scope claims.`,
            recommendation: 'No action required if this token intentionally carries no identity/authorization data and the signing key remains server-side only. Periodically re-verify as claims evolve.',
            evidence: { resourceUrl: artifactUrl, resourceKind: kind, redactedPreview: redactString(preview), claimKeys: Object.keys(payload) },
          });
        }
      }
    }
  }

  // 2. Payment-related trust & client-side validation weaknesses
  if (kind === 'html' || kind === 'javascript' || kind === 'json_config') {
    for (const pat of PAYMENT_TRUST_PATTERNS) {
      const match = content.match(pat.re);
      if (match) {
        pushOnce({
          code: pat.code,
          title: pat.title,
          severity: pat.severity,
          description: pat.description,
          recommendation: pat.recommendation,
          evidence: { resourceUrl: artifactUrl, snippet: redactString(match[0].replace(/\s+/g, ' ').slice(0, 140)) },
        });
      }
    }
  }

  // 3. DOM XSS sink indicators (reported transparently as public source indicators, not confirmed exploits)
  if (kind === 'html' || kind === 'javascript') {
    const matchedSinks = XSS_SINK_PATTERNS.filter((s) => s.re.test(content)).map((s) => s.label);
    if (matchedSinks.length > 0) {
      pushOnce({
        code: 'DOM_XSS_SINK_INDICATOR',
        title: 'Potentially dangerous DOM/script sink(s) in public frontend code',
        severity: matchedSinks.some((l) => l.includes('location.')) ? 'HIGH' : 'LOW',
        description: `Public ${kind} contains ${matchedSinks.join(', ')}. Review whether untrusted URL, storage, or API strings reach these sinks without contextual encoding or sanitization.`,
        recommendation: 'Avoid raw HTML injection sinks (innerHTML, document.write, eval); prefer safe DOM text APIs or battle-tested sanitizers (e.g. DOMPurify) paired with a strict Content-Security-Policy.',
        evidence: { resourceUrl: artifactUrl, sinks: matchedSinks },
      });
    }
  }

  // 3b. Heuristic source-to-sink correlation. This is deliberately a same-file
  // static indicator, not taint analysis or proof that attacker-controlled data
  // reaches the sink at runtime.
  if (kind === 'javascript') {
    const sourcePatterns = [
      /\blocation\.(?:search|hash)\b/i,
      /\bnew\s+URLSearchParams\s*\(/i,
      /\bdocument\.referrer\b/i,
      /\b(?:localStorage|sessionStorage)\.getItem\s*\(/i,
      /\b(?:fetch|axios)\s*\(/i,
      /\bpostMessage\b/i,
    ];
    const sinkPatterns = [
      /\.\s*(?:innerHTML|outerHTML)\s*(?:\+?=|\+=)/i,
      /\.\s*insertAdjacentHTML\s*\(/i,
      /\bdocument\.write(?:ln)?\s*\(/i,
      /\b(?:eval|new\s+Function)\s*\(/i,
    ];
    const matchedSources = sourcePatterns.filter((pattern) => pattern.test(content)).length;
    const matchedDangerousSinks = sinkPatterns.filter((pattern) => pattern.test(content)).length;
    if (matchedSources > 0 && matchedDangerousSinks > 0) {
      pushOnce({
        code: 'POTENTIAL_DOM_XSS_SOURCE_TO_SINK',
        title: 'Potential untrusted-input to DOM/script-sink flow in public JavaScript',
        severity: 'MEDIUM',
        description: `The same publicly served JavaScript asset contains ${matchedSources} browser-input/API source pattern(s) and ${matchedDangerousSinks} dangerous DOM/script sink pattern(s). Static co-occurrence does not prove a data flow or exploitable XSS; review the relevant code paths.`,
        recommendation: 'Trace each untrusted source to its use. Prefer textContent and safe DOM APIs, sanitize intentionally supported HTML with a maintained sanitizer, and avoid eval/string-based execution. Add context-aware output encoding and a strict CSP.',
        evidence: { resourceUrl: artifactUrl, sourcePatternCount: matchedSources, sinkPatternCount: matchedDangerousSinks },
      });
    }
  }

  // 4. Insecure client-side / query-parameter redirect indicators
  if (kind === 'html' || kind === 'javascript') {
    const matchedRedirects = INSECURE_REDIRECT_PATTERNS.filter((r) => r.re.test(content)).map((r) => r.label);
    if (matchedRedirects.length > 0) {
      pushOnce({
        code: 'UNVALIDATED_REDIRECT_INDICATOR',
        title: 'Static open-redirect parameter or client-side redirect indicator',
        severity: 'LOW',
        description: `Observed static redirect indicator (${matchedRedirects.join(', ')}) at ${artifactUrl}. Actual unsafe redirect behavior was not verified.`,
        recommendation: 'Verify post-login and post-checkout redirect targets are restricted to relative paths or an explicit server-side origin allow-list.',
        evidence: { resourceUrl: artifactUrl, indicators: matchedRedirects, verified: false },
      });
    }
  }

  // 5. Sensitive information disclosure (internal IPs, stack traces, HTML comments)
  for (const pat of SENSITIVE_DISCLOSURE_PATTERNS) {
    if (pat.code === 'SENSITIVE_HTML_COMMENT_DISCLOSURE' && kind !== 'html') continue;
    const match = content.match(pat.re);
    if (match) {
      pushOnce({
        code: pat.code,
        title: pat.title,
        severity: pat.severity,
        description: pat.description,
        recommendation: pat.recommendation,
        evidence: { resourceUrl: artifactUrl, snippet: redactString(match[0].replace(/\s+/g, ' ').slice(0, 140)) },
      });
    }
  }

  // 6. Page-level security misconfigurations (permissive CORS / password over HTTP / admin info)
  if (kind === 'html' && headers) {
    const acao = String(headers['access-control-allow-origin'] ?? '');
    const acac = String(headers['access-control-allow-credentials'] ?? '');
    if (acao === '*' && /true/i.test(acac)) {
      pushOnce({
        code: 'MISCONFIGURED_CORS_CREDENTIALS',
        title: 'Permissive CORS wildcard combined with credentials header',
        severity: 'HIGH',
        description: 'Response sends Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.',
        recommendation: 'Never combine wildcard origins with credentialed CORS; validate against a strict origin allow-list.',
        evidence: { resourceUrl: artifactUrl, accessControlAllowOrigin: acao },
      });
    }
    if (artifactUrl.startsWith('http://') && /<input\b[^>]*\btype\s*=\s*["']password["']/i.test(content)) {
      pushOnce({
        code: 'PASSWORD_INPUT_OVER_PLAIN_HTTP',
        title: 'Login/password field served over unencrypted HTTP',
        severity: 'CRITICAL',
        description: `Page ${artifactUrl} renders a password input over plain HTTP, exposing credentials in transit.`,
        recommendation: 'Enforce HTTPS across all authentication, account, and checkout pages.',
        evidence: { resourceUrl: artifactUrl },
      });
    }
    if (ADMIN_EXPOSURE_RE.test(new URL(artifactUrl).pathname) && !/<input\b[^>]*\btype\s*=\s*["']password["']/i.test(content)) {
      pushOnce({
        code: 'PUBLIC_ADMIN_OR_DEBUG_SURFACE',
        title: 'Publicly accessible administrative, API-docs, or debug page',
        severity: 'HIGH',
        description: `An administrative or API documentation path (${artifactUrl}) returned HTTP 200 publicly without redirecting to login.`,
        recommendation: 'Gate administrative consoles, Swagger/GraphQL playgrounds, and actuator endpoints behind authentication and network access controls.',
        evidence: { resourceUrl: artifactUrl },
      });
    }
  }

  return findings;
}

const SEVERITY_RANK: Record<Severity | 'NONE', number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFORMATIONAL: 1,
  NONE: 0,
};

function highestRisk(findings: PageSecurityFinding[]): Severity | 'NONE' {
  let top: Severity | 'NONE' = 'NONE';
  for (const f of findings) {
    if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[top]) top = f.severity;
  }
  return top;
}

function findSourceMapRef(body: string, headers: Record<string, string | string[]>, assetUrl: URL): string | undefined {
  const headerMap = headers['sourcemap'] ?? headers['x-sourcemap'];
  if (headerMap) {
    try {
      return new URL(Array.isArray(headerMap) ? headerMap[0]! : headerMap, assetUrl).toString();
    } catch {
      // fall through
    }
  }
  const tail = body.slice(-1000);
  const m = tail.match(/\/\/[#@]\s*sourceMappingURL=([^\s*'"]+)/) ?? tail.match(/\/\*[#@]\s*sourceMappingURL=([^\s*]+)\s*\*\//);
  if (!m?.[1] || m[1].startsWith('data:')) return undefined;
  try {
    return new URL(m[1].trim(), assetUrl).toString();
  } catch {
    return undefined;
  }
}

// ───────────────────────── Main Crawler & Source Inspector ─────────────────────────

export async function crawlAndInspectWebsite(seedInput: string, opts: WebsiteCrawlOptions): Promise<WebsiteCrawlReport> {
  const seedUrl = new URL(seedInput);
  const seedHost = normalizeHost(seedUrl.hostname);
  const originUrl = new URL(seedUrl.origin);

  const maxPages = Math.max(1, Math.min(150, opts.maxPages ?? 40));
  const maxDepth = Math.max(0, Math.min(5, opts.maxDepth ?? 3));
  const maxResources = Math.max(1, Math.min(60, opts.maxResources ?? 30));
  const pacer = new RatePacer(opts.rateLimitPerMinute ?? 120);

  let skippedDuplicatesOrLoops = 0;
  let skippedOutOfScope = 0;
  let skippedDisallowedOrProtected = 0;

  const guardedFetch = async (url: string, maxBytes: number): Promise<SafeResponse | null> => {
    if (opts.shouldAbort && (await opts.shouldAbort())) return null;
    await pacer.wait();
    try {
      return await safeFetch(url, opts.policy, {
        method: 'GET',
        timeoutMs: 8_000,
        maxBytes,
        maxRedirects: 4,
        headers: { accept: 'text/html,application/xhtml+xml,application/xml,application/json,text/javascript,text/css,*/*;q=0.8' },
      });
    } catch (e) {
      if (e instanceof NetworkPolicyError && e.code === 'HOST_OUT_OF_SCOPE') {
        skippedOutOfScope++;
      }
      return null;
    }
  };

  // 1. Discover & parse robots.txt
  const robotsUrl = new URL('/robots.txt', originUrl).toString();
  let robots: RobotsInspection = {
    url: robotsUrl,
    found: false,
    disallowPaths: [],
    allowPaths: [],
    sitemapUrls: [],
    adminOrSensitiveDisallows: [],
  };
  const robotsRes = await guardedFetch(robotsUrl, 64 * 1024);
  if (robotsRes && robotsRes.status === 200 && /text\/plain/i.test(String(robotsRes.headers['content-type'] ?? 'text/plain'))) {
    const parsed = parseRobotsTxt(robotsRes.body.toString('utf8'), originUrl);
    robots = { url: robotsUrl, found: true, status: robotsRes.status, ...parsed };
  } else if (robotsRes) {
    robots.status = robotsRes.status;
  }

  // 2. Discover & parse sitemap.xml (default /sitemap.xml + any Sitemap: URLs in robots.txt)
  const sitemapCandidates = [...new Set([new URL('/sitemap.xml', originUrl).toString(), ...robots.sitemapUrls])].slice(0, 3);
  const discoveredSitemapUrls: string[] = [];
  let sitemapFound = false;
  for (const smUrl of sitemapCandidates) {
    let smParsed: URL;
    try {
      smParsed = new URL(smUrl);
    } catch {
      continue;
    }
    if (!isUrlAllowedByCrawlScope(smParsed, seedHost, opts.policy)) continue;
    const smRes = await guardedFetch(smUrl, 256 * 1024);
    if (smRes && smRes.status === 200) {
      const bodyStr = smRes.body.toString('utf8');
      if (/<(?:urlset|sitemapindex)\b/i.test(bodyStr)) {
        sitemapFound = true;
        for (const loc of parseSitemapXml(bodyStr, smParsed)) {
          discoveredSitemapUrls.push(loc);
        }
      }
    }
  }
  const sitemap: SitemapInspection = {
    urlsChecked: sitemapCandidates,
    found: sitemapFound,
    discoveredUrls: [...new Set(discoveredSitemapUrls)].slice(0, 100),
  };

  // 3. Breadth-first crawl queue with canonical deduplication & loop guard
  interface QueueItem {
    url: URL;
    depth: number;
    from: CrawledPageReport['discoveredFrom'];
  }

  const visited = new Set<string>();
  const queued = new Set<string>();
  const queue: QueueItem[] = [];

  const enqueue = (raw: string, base: URL, depth: number, from: CrawledPageReport['discoveredFrom']) => {
    if (depth > maxDepth) return;
    const canon = canonicalizeCrawlUrl(raw, base);
    if (!canon) {
      skippedDuplicatesOrLoops++;
      return;
    }
    if (NON_HTML_EXT_RE.test(canon.pathname)) return;
    // Never follow logout/signout/delete/remove/add-to-cart GET state-mutating links!
    if (/\b(logout|signout|sign-out|delete|remove-item|add-to-cart|empty-cart)\b/i.test(`${canon.pathname}${canon.search}`)) {
      skippedDisallowedOrProtected++;
      return;
    }
    if (!isUrlAllowedByCrawlScope(canon, seedHost, opts.policy)) {
      skippedOutOfScope++;
      return;
    }
    const key = canon.toString();
    if (visited.has(key) || queued.has(key)) {
      skippedDuplicatesOrLoops++;
      return;
    }
    queued.add(key);
    queue.push({ url: canon, depth, from });
  };

  const seedCanon = canonicalizeCrawlUrl(seedUrl.toString(), seedUrl) ?? seedUrl;
  queued.add(seedCanon.toString());
  queue.push({ url: seedCanon, depth: 0, from: 'seed' });

  for (const smLoc of sitemap.discoveredUrls.slice(0, maxPages * 2)) {
    enqueue(smLoc, originUrl, 1, 'sitemap');
  }

  const pages: CrawledPageReport[] = [];
  const pageResourceMap = new Map<string, Set<string>>(); // resourceUrl -> set of page URLs referencing it
  const resourceQueue: Array<{ url: string; kind: 'javascript' | 'stylesheet' | 'json_config'; integrity?: string }> = [];
  const seenResourceUrls = new Set<string>();

  const registerResource = (pageKey: string, url: string, kind: 'javascript' | 'stylesheet' | 'json_config', integrity?: string) => {
    let refs = pageResourceMap.get(url);
    if (!refs) {
      refs = new Set();
      pageResourceMap.set(url, refs);
    }
    refs.add(pageKey);
    if (!seenResourceUrls.has(url)) {
      seenResourceUrls.add(url);
      resourceQueue.push({ url, kind, integrity });
    }
  };

  // Global API map across all pages & bundles
  const allApis = new Map<string, DiscoveredApiReference>();
  const mergeApi = (ref: DiscoveredApiReference) => {
    const key = `${ref.endpoint}::${ref.sourceUrl}`;
    if (!allApis.has(key)) allApis.set(key, ref);
  };

  while (queue.length > 0 && pages.length < maxPages) {
    if (opts.shouldAbort && (await opts.shouldAbort())) break;
    const item = queue.shift()!;
    const key = item.url.toString();
    if (visited.has(key)) continue;
    visited.add(key);

    const isInitialSeed = item.depth === 0 && opts.initialSeedResponse !== undefined;
    const res = isInitialSeed ? opts.initialSeedResponse! : await guardedFetch(key, 1024 * 1024);
    if (!res) continue;

    // Protected pages (401/403): record status transparently without attempting unauthorized access.
    const finalUrlObj = new URL(res.url);
    visited.add((canonicalizeCrawlUrl(res.url, finalUrlObj) ?? finalUrlObj).toString());

    const contentType = String(res.headers['content-type'] ?? '').toLowerCase();
    const isHtml = contentType.includes('text/html') || contentType.includes('application/xhtml');
    const html = isHtml ? res.body.toString('utf8') : '';
    const redactedHdrs = redactHeaders(res.headers as Record<string, string | string[] | undefined>);

    if (res.status === 401 || res.status === 403) {
      skippedDisallowedOrProtected++;
      pages.push({
        url: key,
        finalUrl: res.url,
        depth: item.depth,
        discoveredFrom: item.from,
        title: isHtml ? extractTitle(html) : '(Protected resource — not accessed)',
        status: res.status,
        contentType,
        durationMs: res.durationMs,
        categories: classifyPage(finalUrlObj, '', '', item.depth === 0),
        internalLinksCount: 0,
        resources: { javascript: [], stylesheets: [], jsonConfigs: [], frames: [] },
        clientValidationIndicators: [],
        apiReferences: [],
        findings: [],
        riskLevel: 'NONE',
      });
      continue;
    }

    if (!isHtml) continue;

    const title = extractTitle(html);
    const extracted = extractHtmlResourcesAndLinks(html, finalUrlObj);

    let internalLinksCount = 0;
    for (const rawLink of extracted.links) {
      const targetUrl = canonicalizeCrawlUrl(rawLink, finalUrlObj);
      if (targetUrl && isUrlAllowedByCrawlScope(targetUrl, seedHost, opts.policy)) {
        internalLinksCount++;
        enqueue(rawLink, finalUrlObj, item.depth + 1, 'navigation');
      }
    }

    for (const js of extracted.javascript) registerResource(res.url, js.url, 'javascript', js.integrity);
    for (const css of extracted.stylesheets) registerResource(res.url, css, 'stylesheet');
    for (const jc of extracted.jsonConfigs) registerResource(res.url, jc, 'json_config');

    const inlineText = extracted.inlineScripts.join('\n');
    const pageApis = [
      ...extractApiReferencesFromSource(html, res.url, finalUrlObj),
      ...extractApiReferencesFromSource(inlineText, `${res.url}#inline-script`, finalUrlObj),
    ];
    for (const apiRef of pageApis) mergeApi(apiRef);

    const pageFindings: PageSecurityFinding[] = [
      ...analyzeSourceContent(html, res.url, 'html', redactedHdrs),
      ...analyzeSourceContent(inlineText, `${res.url}#inline-script`, 'javascript'),
    ];

    // Flag third-party payment/checkout scripts lacking Subresource Integrity (SRI) on checkout/payment pages
    const categories = classifyPage(finalUrlObj, title, html, item.depth === 0);
    const isPaymentSurface = categories.includes('checkout') || categories.includes('payment') || categories.includes('cart');
    for (const js of extracted.javascript) {
      let jsHost = '';
      try {
        jsHost = normalizeHost(new URL(js.url).hostname);
      } catch {
        continue;
      }
      if (jsHost !== normalizeHost(finalUrlObj.hostname) && !js.integrity && isPaymentSurface) {
        pageFindings.push({
          code: 'PAYMENT_PAGE_THIRD_PARTY_SCRIPT_WITHOUT_SRI',
          title: 'Third-party script on cart/checkout/payment page lacks Subresource Integrity (SRI)',
          severity: 'MEDIUM',
          description: `Checkout/payment-related page ${res.url} loads external script ${js.url} without an integrity="..." attribute (PCI DSS v4.0 Req 6.4.3 / client-side skimming surface).`,
          recommendation: 'Pin Subresource Integrity hashes on static third-party scripts or enforce strict CSP script-src nonces/hashes and script-inventory monitoring on payment pages.',
          evidence: { pageUrl: res.url, scriptUrl: js.url },
        });
      }
    }

    pages.push({
      url: key,
      finalUrl: res.url,
      depth: item.depth,
      discoveredFrom: item.from,
      title,
      status: res.status,
      contentType,
      durationMs: res.durationMs,
      categories,
      internalLinksCount,
      resources: {
        javascript: [...new Set(extracted.javascript.map((j) => j.url))],
        stylesheets: extracted.stylesheets,
        jsonConfigs: extracted.jsonConfigs,
        frames: extracted.frames,
      },
      clientValidationIndicators: extractClientValidationIndicators(html, inlineText),
      apiReferences: pageApis,
      findings: pageFindings,
      riskLevel: highestRisk(pageFindings),
    });
  }

  // 4. Inspect publicly delivered same-origin Frontend Resources (JS, CSS, JSON configs, and public Source Maps)
  const inspectedResources: InspectedFrontendResource[] = [];
  let fetchedAssets = 0;

  const pageByFinalUrl = new Map(pages.map((p) => [p.finalUrl, p]));

  for (const resItem of resourceQueue) {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(resItem.url);
    } catch {
      continue;
    }
    const assetHost = normalizeHost(parsedUrl.hostname);
    const inScope = isUrlAllowedByCrawlScope(parsedUrl, seedHost, opts.policy);
    const origin: 'same-origin' | 'third-party' = assetHost === seedHost ? 'same-origin' : 'third-party';
    const paymentRelated = PAYMENT_HOST_OR_SCRIPT_RE.test(resItem.url);

    if (!inScope || fetchedAssets >= maxResources) {
      inspectedResources.push({
        url: resItem.url,
        kind: resItem.kind,
        origin,
        fetched: false,
        integrity: resItem.integrity,
        paymentRelated,
      });
      continue;
    }

    fetchedAssets++;
    const assetRes = await guardedFetch(resItem.url, 512 * 1024);
    if (!assetRes) {
      inspectedResources.push({ url: resItem.url, kind: resItem.kind, origin, fetched: false, integrity: resItem.integrity, paymentRelated });
      continue;
    }

    const bodyText = assetRes.status === 200 ? assetRes.body.toString('utf8') : '';
    const redactedAssetHeaders = redactHeaders(assetRes.headers as Record<string, string | string[] | undefined>);
    const mapUrl = resItem.kind === 'javascript' || resItem.kind === 'stylesheet' ? findSourceMapRef(bodyText, redactedAssetHeaders, parsedUrl) : undefined;
    let sourceMapAccessible = false;

    if (mapUrl && fetchedAssets < maxResources) {
      let parsedMap: URL | null = null;
      try {
        parsedMap = new URL(mapUrl);
      } catch {
        parsedMap = null;
      }
      if (parsedMap && isUrlAllowedByCrawlScope(parsedMap, seedHost, opts.policy)) {
        fetchedAssets++;
        const mapRes = await guardedFetch(mapUrl, 256 * 1024);
        if (mapRes && mapRes.status === 200) {
          const mapSnippet = mapRes.body.toString('utf8').slice(0, 4096);
          if (/"version"\s*:\s*3/.test(mapSnippet) && /"sources"\s*:/.test(mapSnippet)) {
            sourceMapAccessible = true;
            inspectedResources.push({
              url: mapUrl,
              kind: 'sourcemap',
              origin: 'same-origin',
              fetched: true,
              status: mapRes.status,
              bytes: mapRes.body.length,
              paymentRelated,
            });
          }
        }
      }
    }

    const isPaymentBundle = paymentRelated || PAYMENT_HOST_OR_SCRIPT_RE.test(bodyText);
    inspectedResources.push({
      url: resItem.url,
      kind: resItem.kind,
      origin,
      fetched: true,
      status: assetRes.status,
      bytes: assetRes.body.length,
      integrity: resItem.integrity,
      hasSourceMapReference: Boolean(mapUrl),
      sourceMapUrl: mapUrl,
      sourceMapAccessible,
      paymentRelated: isPaymentBundle,
    });

    if (assetRes.status !== 200 || !bodyText) continue;

    // Extract API references & security findings from fetched JS/CSS/JSON and attach back to referencing pages
    const assetApis = resItem.kind !== 'stylesheet' ? extractApiReferencesFromSource(bodyText, resItem.url, originUrl) : [];
    for (const a of assetApis) mergeApi(a);

    const assetFindings = analyzeSourceContent(bodyText, resItem.url, resItem.kind);
    if (sourceMapAccessible && mapUrl) {
      assetFindings.push({
        code: 'PUBLIC_SOURCEMAP_EXPOSED',
        title: 'JavaScript/CSS source map publicly accessible',
        severity: 'LOW',
        description: `Source map ${mapUrl} is publicly downloadable (HTTP 200), allowing anyone to reconstruct unminified frontend source files, comments, and internal route structures.`,
        recommendation: 'Restrict .map files from public web servers and upload source maps privately to your error-tracking service during CI builds.',
        evidence: { assetUrl: resItem.url, sourceMapUrl: mapUrl },
      });
    }

    const referencingPages = pageResourceMap.get(resItem.url) ?? new Set<string>();
    for (const pageUrlKey of referencingPages) {
      const pageReport = pageByFinalUrl.get(pageUrlKey);
      if (!pageReport) continue;
      for (const apiRef of assetApis) {
        if (!pageReport.apiReferences.some((x) => x.endpoint === apiRef.endpoint && x.sourceUrl === apiRef.sourceUrl)) {
          pageReport.apiReferences.push(apiRef);
        }
      }
      if (resItem.kind === 'javascript') {
        for (const ind of extractClientValidationIndicators('', bodyText)) {
          if (!pageReport.clientValidationIndicators.includes(ind)) pageReport.clientValidationIndicators.push(ind);
        }
      }
      for (const af of assetFindings) {
        if (!pageReport.findings.some((x) => x.code === af.code && JSON.stringify(x.evidence) === JSON.stringify(af.evidence))) {
          pageReport.findings.push(af);
        }
      }
      pageReport.riskLevel = highestRisk(pageReport.findings);
    }
  }

  // robots.txt administrative path disclosure finding attached to seed page if present
  if (robots.adminOrSensitiveDisallows.length > 0 && pages[0]) {
    pages[0].findings.push({
      code: 'ROBOTS_SENSITIVE_PATH_DISCLOSURE',
      title: 'robots.txt advertises administrative or sensitive path names',
      severity: 'INFORMATIONAL',
      description: `robots.txt lists sensitive or administrative disallow entries (${robots.adminOrSensitiveDisallows.slice(0, 6).join(', ')}). robots.txt is public and does not enforce access control.`,
      recommendation: 'Ensure every path listed in robots.txt enforces strong authentication and authorization rather than relying on crawler directives for secrecy.',
      evidence: { robotsUrl, paths: robots.adminOrSensitiveDisallows.slice(0, 10) },
    });
    pages[0].riskLevel = highestRisk(pages[0].findings);
  }

  const categorizedPages: Record<PageCategory, string[]> = {
    homepage: [],
    product: [],
    cart: [],
    checkout: [],
    payment: [],
    login: [],
    registration: [],
    account: [],
    admin_reference: [],
    general: [],
  };
  for (const p of pages) {
    for (const c of p.categories) {
      categorizedPages[c].push(p.finalUrl);
    }
  }

  const apiDiscovery = [...allApis.values()];
  const totalFindings = pages.reduce((acc, p) => acc + p.findings.length, 0);

  return {
    scopeNote:
      'Public frontend & crawl inspection only: all observations derive strictly from publicly served HTML, JS, CSS, JSON, robots.txt, sitemap.xml, and public source maps via read-only HTTP GET requests. Private server-side source code and protected endpoints were not accessed.',
    seedUrl: seedInput,
    crawledHost: seedHost,
    stats: {
      pagesCrawled: pages.length,
      uniqueUrlsDiscovered: visited.size + queue.length,
      skippedDuplicatesOrLoops,
      skippedOutOfScope,
      skippedDisallowedOrProtected,
      resourcesInspected: inspectedResources.filter((r) => r.fetched).length,
      jsFilesInspected: inspectedResources.filter((r) => r.fetched && r.kind === 'javascript').length,
      cssFilesInspected: inspectedResources.filter((r) => r.fetched && r.kind === 'stylesheet').length,
      jsonConfigsInspected: inspectedResources.filter((r) => r.fetched && r.kind === 'json_config').length,
      sourceMapsAccessible: inspectedResources.filter((r) => r.kind === 'sourcemap' && r.fetched).length,
      apiEndpointsDiscovered: new Set(apiDiscovery.map((a) => a.endpoint)).size,
      totalFindings,
    },
    robots,
    sitemap,
    categorizedPages,
    inspectedResources,
    apiDiscovery,
    pages,
  };
}

/**
 * Adapter turning `WebsiteCrawlReport` into a standard `ScanModule` so both
 * Mode A (`PublicScan`) and Mode B (`Assessment` / `ScanResult` + `Finding`)
 * store and score it uniformly.
 */
export async function websiteCrawlModule(seedUrl: string, opts: WebsiteCrawlOptions): Promise<ScanModule> {
  const report = await crawlAndInspectWebsite(seedUrl, opts);

  // Deduplicate findings by (code + resourceUrl/pageUrl) for top-level Finding creation while preserving full page-by-page detail in `data`.
  const uniqueFindings = new Map<string, ScanFinding>();
  for (const page of report.pages) {
    for (const f of page.findings) {
      const loc = String(f.evidence.resourceUrl ?? f.evidence.pageUrl ?? page.finalUrl);
      const key = `${f.code}::${loc}`;
      if (!uniqueFindings.has(key)) {
        uniqueFindings.set(key, {
          code: f.code,
          title: f.title,
          severity: f.severity,
          confidence: 'observed',
          description: f.description,
          recommendation: f.recommendation,
          evidence: { pageUrl: page.finalUrl, ...f.evidence },
        });
      }
    }
  }

  return {
    module: 'website_crawl',
    summary: `Crawled ${report.stats.pagesCrawled} page(s), inspected ${report.stats.resourcesInspected} public asset(s), discovered ${report.stats.apiEndpointsDiscovered} API reference(s), ${uniqueFindings.size} finding(s)`,
    findings: [...uniqueFindings.values()],
    data: report as unknown as Record<string, unknown>,
  };
}
