/**
 * Run-mode abstraction (Safety constraint #3).
 *
 * Every scan runs in exactly one of three run modes, which describe the most
 * intrusive thing the scan is permitted to do:
 *
 *   PASSIVE      Read-only observation. Fetches/parses what the target already
 *                serves; crafts no attack input and changes no server state.
 *   SAFE_ACTIVE  Bounded, non-destructive active probing. Sends crafted but
 *                inert inputs (canaries, arithmetic/echo markers, single benign
 *                writes) and never mutates payment/checkout/order state.
 *   FULL         Destructive / payment-mutating testing. State-changing probes
 *                against cart/coupon/refund/webhook/workflow/authorization
 *                surfaces.
 *
 * The run mode is DERIVED from the modules an operator approved for a website:
 * it is the highest tier present among them. It is never auto-escalated — an
 * operator reaches FULL only by explicitly approving a FULL-tier module, and
 * the orchestration start endpoint additionally requires a one-time, per-host
 * confirmation before a FULL-mode run is queued (see routes.ts).
 *
 * This layer is purely additive: it classifies the existing module tags and
 * does not relax any existing gate. FULL-tier modules remain independently
 * guarded by WebsiteSecurityConfig.activeTamperingAuthorized /
 * mutatingAuthzTestsAuthorized and by production-safety-guard.ts.
 */
import { IMPLEMENTED_DEEP_SCAN_MODULES } from './module-tags';

export type RunMode = 'PASSIVE' | 'SAFE_ACTIVE' | 'FULL';

/** Ordering used to pick the most intrusive tier present in a module set. */
const TIER_RANK: Record<RunMode, number> = { PASSIVE: 0, SAFE_ACTIVE: 1, FULL: 2 };

/**
 * Tier of every implemented module tag. Keyed by tag so that adding a new tag
 * to IMPLEMENTED_DEEP_SCAN_MODULES without classifying it here fails fast (see
 * the completeness assertion below) rather than silently defaulting to a weaker
 * tier.
 */
export const MODULE_TIERS: Readonly<Record<string, RunMode>> = {
  // --- PASSIVE: read-only, no crafted input, no state change. ---
  PASSIVE_WEBSITE_SCAN: 'PASSIVE',
  DATABASE_METADATA: 'PASSIVE',
  PAYMENT_PRICE_INTEGRITY: 'PASSIVE',
  TOKEN_API_CAPABILITY: 'PASSIVE',
  API_SECURITY: 'PASSIVE',
  SRI_CHECK_SAFE: 'PASSIVE',
  SCRIPT_CHANGE_MONITOR_SAFE: 'PASSIVE',
  DEPENDENCY_CVE_CHECK_SAFE: 'PASSIVE',
  TECH_FINGERPRINT_SAFE: 'PASSIVE',
  SUBDOMAIN_ENUM_SAFE: 'PASSIVE',

  // --- SAFE_ACTIVE: bounded, inert, non-destructive active probes. ---
  SQL_INJECTION_SAFE: 'SAFE_ACTIVE',
  XSS_REFLECTION_SAFE: 'SAFE_ACTIVE',
  SSRF_CALLBACK_SAFE: 'SAFE_ACTIVE',
  DOM_XSS_BROWSER: 'SAFE_ACTIVE',
  CSRF_ACTIVE_SAFE: 'SAFE_ACTIVE',
  OPEN_REDIRECT_ACTIVE_SAFE: 'SAFE_ACTIVE',
  INJECTION_PROBES_SAFE: 'SAFE_ACTIVE',
  XXE_PROBE_SAFE: 'SAFE_ACTIVE',
  FILE_UPLOAD_PROBE_SAFE: 'SAFE_ACTIVE',
  PASSWORD_RESET_CHECKS_SAFE: 'SAFE_ACTIVE',
  // Query (read-only) GraphQL authz check is SAFE_ACTIVE; the mutation variant
  // is independently gated by mutatingAuthzTestsAuthorized at execution time.
  API_GRAPHQL_AUTHZ_TESTS: 'SAFE_ACTIVE',
  API_RATE_LIMIT_PROBE_SAFE: 'SAFE_ACTIVE',
  STORED_XSS_SAFE: 'SAFE_ACTIVE',
  CLICKJACKING_ACTIVE_SAFE: 'SAFE_ACTIVE',

  // --- FULL: destructive / payment-mutating, state-changing probes. ---
  PAYMENT_ACTIVE_TAMPERING: 'FULL',
  MUTATING_AUTHZ_TESTS: 'FULL',
  PAYMENT_WEBHOOK_SECURITY_TESTS: 'FULL',
  PAYMENT_COUPON_ABUSE_TEST: 'FULL',
  PAYMENT_RACE_CONDITION_TEST: 'FULL',
  PAYMENT_REFUND_ABUSE_TEST: 'FULL',
  WORKFLOW_BYPASS_TEST: 'FULL',
};

// Fail fast if a module tag is implemented but not classified here. This keeps
// the run-mode map authoritative: a new destructive tag cannot be shipped
// without a human deciding its tier.
{
  const unclassified = IMPLEMENTED_DEEP_SCAN_MODULES.filter((m) => !(m in MODULE_TIERS));
  if (unclassified.length > 0) {
    throw new Error(`run-mode.ts: unclassified module tag(s): ${unclassified.join(', ')}`);
  }
}

/** Narrows an unknown value (e.g. a Prisma JSON column) to a string[]. */
function asModuleList(approvedModules: unknown): string[] {
  return Array.isArray(approvedModules) ? approvedModules.filter((m): m is string => typeof m === 'string') : [];
}

/** Tier of a single module tag; unknown tags are treated as PASSIVE (safest). */
export function tierForModule(moduleTag: string): RunMode {
  return MODULE_TIERS[moduleTag] ?? 'PASSIVE';
}

/**
 * The run mode of a scan = the most intrusive tier among its approved modules.
 * Empty / unknown input is PASSIVE. Never escalates beyond what the modules
 * themselves imply.
 */
export function effectiveRunMode(approvedModules: unknown): RunMode {
  let mode: RunMode = 'PASSIVE';
  for (const m of asModuleList(approvedModules)) {
    const tier = tierForModule(m);
    if (TIER_RANK[tier] > TIER_RANK[mode]) mode = tier;
  }
  return mode;
}

/** FULL-tier modules present in the set, for display / confirmation prompts. */
export function fullTierModules(approvedModules: unknown): string[] {
  return asModuleList(approvedModules).filter((m) => tierForModule(m) === 'FULL');
}

/** True when the scan would perform destructive / payment-mutating testing. */
export function requiresFullConfirmation(approvedModules: unknown): boolean {
  return effectiveRunMode(approvedModules) === 'FULL';
}
