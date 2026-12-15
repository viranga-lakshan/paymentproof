/**
 * Types and constants shared by the API, workers and dashboard.
 * Kept free of runtime dependencies so the browser bundle stays small.
 */

// ───────────────────────── Enumerations ─────────────────────────
// Mirrors of the Prisma enums (the dashboard must not import Prisma).

export const ORG_ROLES = ['OWNER', 'SECURITY_ADMIN', 'SECURITY_RESEARCHER', 'REPORT_VIEWER'] as const;
export type OrgRole = (typeof ORG_ROLES)[number];

export const TARGET_ENVIRONMENTS = ['PRODUCTION', 'STAGING', 'TESTING', 'LOCAL_LAB'] as const;
export type TargetEnvironment = (typeof TARGET_ENVIRONMENTS)[number];

export const TARGET_STATUSES = [
  'PENDING_VERIFICATION',
  'VERIFICATION_REQUIRED',
  'VERIFIED',
  'APPROVED_PASSIVE',
  'APPROVED_DEEP',
  'SUSPENDED',
  'EXPIRED',
] as const;
export type TargetStatus = (typeof TARGET_STATUSES)[number];

export const VERIFICATION_METHODS = ['DNS_TXT', 'HTTP_FILE'] as const;
export type VerificationMethod = (typeof VERIFICATION_METHODS)[number];

export const ASSESSMENT_MODES = ['PASSIVE', 'DEEP'] as const;
export type AssessmentMode = (typeof ASSESSMENT_MODES)[number];

export const ASSESSMENT_STATUSES = ['PENDING_APPROVAL', 'APPROVED', 'RUNNING', 'COMPLETED', 'CANCELLED', 'EXPIRED', 'FAILED'] as const;
export type AssessmentStatus = (typeof ASSESSMENT_STATUSES)[number];

export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const FINDING_STATUSES = [
  'CONFIRMED',
  'SUSPECTED',
  'NEEDS_MANUAL_REVIEW',
  'NOT_TESTED',
  'FALSE_POSITIVE',
  'FIXED',
  'RETEST_PASSED',
] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];

// ───────────────────────── Test methods ─────────────────────────

export const TEST_METHODS = [
  'PASSIVE_HTTP',
  'TLS_INSPECTION',
  'SECURITY_HEADERS',
  'COOKIE_INSPECTION',
  'SCRIPT_INVENTORY',
  'WEBSITE_CRAWL',
  'CHECKOUT_DISCOVERY',
  'PROVIDER_DETECTION',
  'WEBHOOK_VALIDATION',
  'PAYMENT_LOGIC',
  'FULFILMENT_AUTHORIZATION',
  'API_SECURITY_ACTIVE',
  'ZAP_BASELINE',
] as const;
export type TestMethod = (typeof TEST_METHODS)[number];

export interface TestMethodInfo {
  label: string;
  description: string;
  /** Minimum assessment mode that may include this method. */
  requires: AssessmentMode;
  /** Methods that change state on the target. Never allowed against PRODUCTION. */
  stateChanging: boolean;
}

export const TEST_METHOD_INFO: Record<TestMethod, TestMethodInfo> = {
  PASSIVE_HTTP: { label: 'HTTP availability', description: 'Status, redirect chain and response time.', requires: 'PASSIVE', stateChanging: false },
  TLS_INSPECTION: { label: 'HTTPS & TLS', description: 'HTTPS enforcement, certificate validity and expiry.', requires: 'PASSIVE', stateChanging: false },
  SECURITY_HEADERS: { label: 'Security headers', description: 'CSP, HSTS, framing and related headers.', requires: 'PASSIVE', stateChanging: false },
  COOKIE_INSPECTION: { label: 'Cookie attributes', description: 'Secure, HttpOnly and SameSite flags (values never stored).', requires: 'PASSIVE', stateChanging: false },
  SCRIPT_INVENTORY: { label: 'JavaScript inventory', description: 'Loaded scripts, origins and integrity metadata.', requires: 'PASSIVE', stateChanging: false },
  WEBSITE_CRAWL: { label: 'Website crawl & source inspection', description: 'Crawl public pages, robots/sitemap, frontend JS/CSS/JSON/sourcemaps and observable API references.', requires: 'PASSIVE', stateChanging: false },
  CHECKOUT_DISCOVERY: { label: 'Checkout discovery', description: 'Locate public checkout pages without placing orders.', requires: 'PASSIVE', stateChanging: false },
  PROVIDER_DETECTION: { label: 'Payment provider detection', description: 'Identify providers from observable public evidence.', requires: 'PASSIVE', stateChanging: false },
  WEBHOOK_VALIDATION: { label: 'Webhook validation', description: 'Signature, replay and timestamp handling (test endpoints).', requires: 'DEEP', stateChanging: true },
  PAYMENT_LOGIC: { label: 'Payment logic tests', description: 'PP-001 … PP-012 against sandbox or lab fixtures.', requires: 'DEEP', stateChanging: true },
  FULFILMENT_AUTHORIZATION: { label: 'Fulfilment authorization', description: 'Release only after verified payment (mock warehouse).', requires: 'DEEP', stateChanging: true },
  API_SECURITY_ACTIVE: { label: 'Active API checks', description: 'Authorization boundaries with synthetic accounts.', requires: 'DEEP', stateChanging: true },
  ZAP_BASELINE: { label: 'OWASP ZAP baseline', description: 'ZAP baseline scan within approved scope.', requires: 'DEEP', stateChanging: false },
};

export const PASSIVE_METHODS = TEST_METHODS.filter((m) => TEST_METHOD_INFO[m].requires === 'PASSIVE');

// ───────────────────────── RBAC ─────────────────────────

export const PERMISSIONS = {
  'org.settings.manage': 'Change organization settings and data retention',
  'team.view': 'View team members',
  'team.manage': 'Invite, remove and change roles of team members',
  'publicscan.view': 'View public website scanner results',
  'publicscan.create': 'Run the public website scanner against any public URL (no ownership verification required)',
  'target.view': 'View targets',
  'target.create': 'Register targets',
  'target.verify': 'Start and check domain ownership verification',
  'target.approve': 'Approve targets for passive or deep testing, suspend targets (never required for the public scanner)',
  'assessment.view': 'View assessments',
  'assessment.create': 'Create assessments',
  'assessment.approve': 'Approve assessment scope and authorization',
  'assessment.execute': 'Start and cancel assessments',
  'labmerchant.view': 'View the built-in mock merchant lab used by PP-001…012 payment tests',
  'labmerchant.manage': 'Reset the mock merchant lab and toggle its vulnerable/fixed demonstration mode',
  'finding.view': 'View findings',
  'finding.manage': 'Triage and update findings',
  'evidence.view': 'View evidence',
  'report.view': 'View and download reports',
  'report.generate': 'Generate reports',
  'audit.view': 'View audit logs',
} as const;
export type Permission = keyof typeof PERMISSIONS;

const ALL = Object.keys(PERMISSIONS) as Permission[];

export const ROLE_DEFINITIONS: Record<OrgRole, { name: string; description: string; privileged: boolean; permissions: Permission[] }> = {
  OWNER: {
    name: 'Organization Owner',
    description: 'Full control of the organization, its members and settings.',
    privileged: true,
    permissions: ALL,
  },
  SECURITY_ADMIN: {
    name: 'Security Administrator',
    description: 'Approves targets and assessments, manages findings and the team.',
    privileged: true,
    permissions: ALL.filter((p) => p !== 'org.settings.manage'),
  },
  SECURITY_RESEARCHER: {
    name: 'Security Researcher',
    description: 'Registers targets, runs approved assessments and triages findings.',
    privileged: false,
    permissions: [
      'team.view',
      'publicscan.view',
      'publicscan.create',
      'target.view',
      'target.create',
      'target.verify',
      'assessment.view',
      'assessment.create',
      'assessment.execute',
      'finding.view',
      'finding.manage',
      'evidence.view',
      'report.view',
      'report.generate',
      'labmerchant.view',
      'labmerchant.manage',
    ],
  },
  REPORT_VIEWER: {
    name: 'Report Viewer',
    description: 'Read-only access to assessments, findings and reports.',
    privileged: false,
    permissions: ['publicscan.view', 'target.view', 'assessment.view', 'finding.view', 'report.view', 'labmerchant.view'],
  },
};

export function roleHasPermission(role: OrgRole, permission: Permission): boolean {
  return ROLE_DEFINITIONS[role].permissions.includes(permission);
}

// ───────────────────────── API envelopes ─────────────────────────

export interface ApiError {
  error: { code: string; message: string; details?: unknown; requestId?: string };
}

export interface Paginated<T> {
  items: T[];
  page: number;
  pageSize: number;
  total: number;
}

export const VERIFICATION_TXT_PREFIX = '_paymentproof';
export const VERIFICATION_WELL_KNOWN_PATH = '/.well-known/paymentproof-verification.txt';
export const VERIFICATION_VALUE_PREFIX = 'paymentproof-verification=';
