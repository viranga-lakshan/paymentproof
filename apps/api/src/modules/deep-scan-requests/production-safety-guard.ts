import { createHash } from 'node:crypto';
import type { ApiAuthzStoredConfig } from './website-config';

export type ProductionRequestClassification =
  | 'SAFE_READ'
  | 'REVIEW_REQUIRED'
  | 'BLOCKED_IN_PRODUCTION'
  | 'UNKNOWN';

export interface SafetyDecision {
  classification: ProductionRequestClassification;
  allowed: boolean;
  reason: string;
  endpoint: string;
  method: string;
}

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

const BLOCKED_PATH_OR_QUERY =
  /\/(checkout|pay|payment|charge|capture|refund|cancel|void|settle|confirm|submit|create|update|delete|remove|destroy|webhook|ipn|callback|logout|signout|sign-out|log-out|reset-password|change-password|place-order|complete-order|process-payment)\b|[?&](action|cmd|op|do)=(create|update|delete|remove|pay|refund|cancel|confirm|submit|logout)/i;

const REVIEW_PATH_OR_QUERY =
  /\/(cart|basket|bag|order|orders|billing|invoice|invoices|subscription|account|profile|session|token)\b/i;

const READ_ONLY_INDICATORS =
  /\/(health|status|version|openapi|swagger|api-docs|robots\.txt|sitemap\.xml|products?|catalog|categories|items?|search|graphql|me|profile|account|orders?|payments?|invoices?|cart)\b/i;

/**
 * Classifies an HTTP request before it is sent to a live production target.
 * Unknown or potentially state-changing requests (including legacy GET routes
 * with side-effect keywords) default to blocked.
 */
export function classifyProductionRequest(
  urlOrPath: string,
  method: string,
  options: { allowReadOnlyGraphqlPost?: boolean; purpose?: string } = {},
): SafetyDecision {
  const upperMethod = method.toUpperCase();
  let pathname = urlOrPath;
  let search = '';
  try {
    const parsed = new URL(urlOrPath, 'https://approved.invalid');
    pathname = parsed.pathname;
    search = parsed.search;
  } catch {
    return {
      classification: 'UNKNOWN',
      allowed: false,
      reason: 'Malformed URL/path defaults to blocked in production.',
      endpoint: urlOrPath,
      method: upperMethod,
    };
  }

  const combined = `${pathname}${search}`;
  const isGraphqlPath = /\/graphql\b/i.test(pathname);

  if (MUTATING_METHODS.has(upperMethod)) {
    if (upperMethod === 'POST' && options.allowReadOnlyGraphqlPost && isGraphqlPath) {
      return {
        classification: 'SAFE_READ',
        allowed: true,
        reason: 'Bounded read-only GraphQL introspection/query check.',
        endpoint: pathname,
        method: upperMethod,
      };
    }
    return {
      classification: 'BLOCKED_IN_PRODUCTION',
      allowed: false,
      reason: `HTTP ${upperMethod} is blocked in production-safe mode to prevent state or financial changes.`,
      endpoint: pathname,
      method: upperMethod,
    };
  }

  if (upperMethod !== 'GET' && upperMethod !== 'HEAD' && upperMethod !== 'OPTIONS') {
    return {
      classification: 'UNKNOWN',
      allowed: false,
      reason: `Unsupported HTTP method ${upperMethod} defaults to blocked.`,
      endpoint: pathname,
      method: upperMethod,
    };
  }

  if (
    options.purpose === 'checkout_page_read_only' &&
    upperMethod === 'GET' &&
    /^\/checkout\/?$/i.test(pathname) &&
    !search
  ) {
    return {
      classification: 'SAFE_READ',
      allowed: true,
      reason: 'Read-only checkout page inspection; form submission and mutations remain blocked.',
      endpoint: pathname,
      method: upperMethod,
    };
  }

  if (BLOCKED_PATH_OR_QUERY.test(combined)) {
    return {
      classification: 'BLOCKED_IN_PRODUCTION',
      allowed: false,
      reason: 'Path or query contains state-changing payment/order/session action keywords; blocked even on GET.',
      endpoint: pathname,
      method: upperMethod,
    };
  }

  if (options.purpose === 'graphql_discovery' || options.purpose === 'openapi_discovery' || options.purpose === 'public_page_read') {
    return {
      classification: 'SAFE_READ',
      allowed: true,
      reason: `Approved read-only ${options.purpose} probe.`,
      endpoint: pathname,
      method: upperMethod,
    };
  }

  if (options.purpose === 'authenticated_read_only_resource') {
    return {
      classification: 'SAFE_READ',
      allowed: true,
      reason: 'Explicitly scoped read-only GET resource inspection for authorized test account.',
      endpoint: pathname,
      method: upperMethod,
    };
  }

  if (REVIEW_PATH_OR_QUERY.test(combined)) {
    return {
      classification: 'REVIEW_REQUIRED',
      allowed: false,
      reason: 'Endpoint touches cart/order/account state and requires explicit read-only purpose.',
      endpoint: pathname,
      method: upperMethod,
    };
  }

  if (READ_ONLY_INDICATORS.test(combined) || pathname === '/' || /\.(html|js|css|json|xml|txt)$/i.test(pathname)) {
    return {
      classification: 'SAFE_READ',
      allowed: true,
      reason: 'Read-only static, discovery, or catalog endpoint.',
      endpoint: pathname,
      method: upperMethod,
    };
  }

  return {
    classification: 'UNKNOWN',
    allowed: false,
    reason: 'Unknown endpoint behavior defaults to blocked in production.',
    endpoint: pathname,
    method: upperMethod,
  };
}

export function assertSafeProductionRequest(
  urlOrPath: string,
  method: string,
  options: { allowReadOnlyGraphqlPost?: boolean; purpose?: string } = {},
): SafetyDecision {
  const decision = classifyProductionRequest(urlOrPath, method, options);
  if (!decision.allowed) {
    throw new Error(`ProductionSafetyGuard blocked ${decision.method} ${decision.endpoint}: ${decision.reason}`);
  }
  return decision;
}

/**
 * Stops further active requests if consecutive 5xx/timeout anomalies indicate
 * possible operational impact on the live production target.
 */
export class ProductionCircuitBreaker {
  private consecutiveAnomalies = 0;
  private readonly maxConsecutiveAnomalies: number;
  private tripped = false;

  constructor(maxConsecutiveAnomalies = 4) {
    this.maxConsecutiveAnomalies = maxConsecutiveAnomalies;
  }

  recordResponse(status: number): void {
    if (status >= 500 || status === 429) {
      this.consecutiveAnomalies += 1;
      if (this.consecutiveAnomalies >= this.maxConsecutiveAnomalies) {
        this.tripped = true;
      }
      return;
    }
    this.consecutiveAnomalies = 0;
  }

  recordFailure(): void {
    this.consecutiveAnomalies += 1;
    if (this.consecutiveAnomalies >= this.maxConsecutiveAnomalies) {
      this.tripped = true;
    }
  }

  isTripped(): boolean {
    return this.tripped;
  }
}

/**
 * Builds outbound authentication headers for an authorized test identity
 * supporting Bearer/JWT, Session Cookies, API Keys, and Basic Auth.
 */
export function buildAuthHeadersForIdentity(
  cfg: ApiAuthzStoredConfig,
  identity: 'A' | 'B',
): Record<string, string> {
  const baseCustom: Record<string, string> = {};
  for (const [k, v] of Object.entries(cfg.customHeaders ?? {})) {
    const lk = k.trim().toLowerCase();
    if (/^[a-z0-9-]+$/.test(lk) && v) baseCustom[lk] = v.trim();
  }
  const token = identity === 'A' ? cfg.ownerBearerToken : cfg.otherTenantBearerToken;
  const email = identity === 'A' ? cfg.accountAEmail : cfg.accountBEmail;
  const password = identity === 'A' ? cfg.accountAPassword : cfg.accountBPassword;

  if (cfg.authType === 'BASIC' && email && password) {
    const encoded = Buffer.from(`${email}:${password}`, 'utf8').toString('base64');
    return { ...baseCustom, authorization: `Basic ${encoded}` };
  }

  if (!token) return baseCustom;

  if (cfg.authType === 'COOKIE' || cfg.authType === 'SESSION_LOGIN') {
    const cookieVal = token.includes('=') ? token : `session=${token}`;
    return { ...baseCustom, cookie: cookieVal };
  }

  if (cfg.authType === 'API_KEY') {
    const colonIdx = token.indexOf(':');
    if (colonIdx > 0 && colonIdx < 40 && !token.startsWith('eyJ')) {
      const headerName = token.slice(0, colonIdx).trim().toLowerCase();
      const headerVal = token.slice(colonIdx + 1).trim();
      if (/^[a-z0-9-]+$/.test(headerName) && headerVal) {
        return { ...baseCustom, [headerName]: headerVal };
      }
    }
    return { ...baseCustom, 'x-api-key': token };
  }

  return { ...baseCustom, authorization: token.toLowerCase().startsWith('bearer ') ? token : `Bearer ${token}` };
}

/**
 * Redacts Bearer tokens, JWTs, cookies, passwords, API secrets, and PII
 * before any evidence, header, or body excerpt is stored or rendered.
 */
export function redactSensitiveText(input: string): string {
  return input
    .replace(/(bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi, '$1[REDACTED]')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b/g, '[REDACTED_JWT]')
    .replace(/((?:cookie|set-cookie|authorization|x-api-key|api[_-]?key|csrf[_-]?token|password|secret)\s*[:=]\s*)([^\s;,\r\n"']+)/gi, '$1[REDACTED]')
    .replace(/\b(sk_live|pk_live|rk_live|sk_test|whsec|ghp|AKIA)[A-Za-z0-9_]{8,}\b/g, '$1_[REDACTED]')
    .replace(/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, '[REDACTED_EMAIL]')
    .slice(0, 1200);
}

export function sha256Hex(value: string | Buffer): string {
  return createHash('sha256').update(value).digest('hex');
}
