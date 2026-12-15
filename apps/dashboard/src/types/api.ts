import type { AssessmentMode, AssessmentStatus, OrgRole, Permission, TargetEnvironment, TargetStatus, TestMethod } from '@paymentproof/shared-types';

export interface Me {
  user: { id: string; email: string; name: string; mfaEnabled: boolean; platformRole: string; timezone: string; locale: string };
  session: { mfaVerified: boolean; mfaPending: boolean };
  organizations: Array<{ id: string; name: string; slug: string; plan: string; role: OrgRole; permissions: Permission[] }>;
}

export interface VerificationInstructions {
  method: 'DNS_TXT' | 'HTTP_FILE';
  expectedValue: string;
  dnsRecordName?: string;
  dnsRecordType?: 'TXT';
  fileUrl?: string;
  expiresAt: string;
}

export interface Target {
  id: string;
  url: string;
  domain: string;
  displayDomain: string;
  businessName: string;
  websitePlatform: string | null;
  ecommercePlatform: string | null;
  paymentProvider: string | null;
  environment: TargetEnvironment;
  status: TargetStatus;
  approvedScope: string[];
  ownerAuthorizerName: string;
  ownerAuthorizerTitle: string;
  assessmentContactName: string;
  assessmentContactEmail: string;
  verifiedAt: string | null;
  verificationExpiresAt: string | null;
  createdAt: string;
  updatedAt: string;
  pendingVerification: null | { id: string; attempts: number; lastCheckedAt: string | null; failureReason: string | null; instructions: VerificationInstructions };
}

export interface TargetDetail extends Target {
  assessmentCount: number;
  verifications: Array<{ id: string; method: string; status: string; attempts: number; failureReason: string | null; lastCheckedAt: string | null; verifiedAt: string | null; expiresAt: string; createdAt: string }>;
  authorizations: Array<{ id: string; kind: string; authorizerName: string; authorizerTitle: string; approvedBy: string; attestationHash: string; validFrom: string; validUntil: string; revokedAt: string | null; createdAt: string }>;
}

export interface ScanJob {
  id: string;
  method: TestMethod;
  status: 'QUEUED' | 'RUNNING' | 'SUCCEEDED' | 'FAILED' | 'CANCELLED';
  progress: number;
  error: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  createdAt: string;
}

export interface AssessmentSummary {
  id: string;
  reference: string;
  name: string;
  mode: AssessmentMode;
  status: AssessmentStatus;
  environment: TargetEnvironment;
  startsAt: string;
  expiresAt: string;
  createdAt: string;
  target: { id: string; displayDomain: string; environment: TargetEnvironment };
  owner: { name: string };
  _count: { findings: number };
}

export interface AssessmentDetail extends Omit<AssessmentSummary, 'target' | '_count' | 'owner'> {
  allowedMethods: TestMethod[];
  rateLimitPerMinute: number;
  maxConcurrency: number;
  notes: string | null;
  approvedAt: string | null;
  startedAt: string | null;
  completedAt: string | null;
  ownerId: string;
  target: { id: string; domain: string; displayDomain: string; businessName: string; environment: TargetEnvironment; status: TargetStatus };
  owner: { id: string; name: string };
  approvedBy: { id: string; name: string } | null;
  scopeRules: Array<{ id: string; type: 'INCLUDE' | 'EXCLUDE'; hostPattern: string }>;
  scanJobs: ScanJob[];
  authorizationRecord: null | { id: string; attestationHash: string; validFrom: string; validUntil: string; revokedAt: string | null; authorizerName: string; authorizerTitle: string };
  _count: { findings: number; evidence: number; reports: number };
}

export interface Paginated<T> {
  items: T[];
  page: number;
  pageSize: number;
  total: number;
}

export interface AuditEntry {
  id: string;
  action: string;
  entityType: string;
  entityId: string | null;
  metadata: Record<string, unknown>;
  requestId: string | null;
  createdAt: string;
  actor: { id: string; name: string } | null;
}

export interface Overview {
  cards: Record<
    'totalTargets' | 'verifiedDomains' | 'completedAssessments' | 'activeAssessments' | 'pendingApprovals' | 'confirmedVulnerabilities' | 'criticalFindings' | 'unresolvedFindings' | 'generatedReports',
    number
  >;
  findingsBySeverity: Array<{ severity: string; count: number }>;
  findingsByStatus: Array<{ status: string; count: number }>;
  targetsByStatus: Array<{ status: string; count: number }>;
  assessmentActivity: Array<{ week: string; created: number; completed: number }>;
  recentActivity: Array<{ id: string; action: string; entityType: string; entityId: string | null; createdAt: string; actor: { name: string } | null }>;
}

// ───────────────────── Public Scanner & Website Crawl Types ─────────────────────

export type ScanSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';

export interface ScanFindingItem {
  code: string;
  title: string;
  severity: ScanSeverity;
  confidence?: string;
  description: string;
  recommendation: string;
  evidence?: Record<string, unknown>;
}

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

export interface CrawledPageReport {
  url: string;
  finalUrl: string;
  depth: number;
  discoveredFrom: 'seed' | 'navigation' | 'sitemap' | 'robots';
  title: string;
  status: number;
  contentType: string;
  durationMs: number;
  categories: string[];
  internalLinksCount: number;
  resources: {
    javascript: string[];
    stylesheets: string[];
    jsonConfigs: string[];
    frames: string[];
  };
  clientValidationIndicators: string[];
  apiReferences: DiscoveredApiReference[];
  findings: ScanFindingItem[];
  riskLevel: ScanSeverity | 'NONE';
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
  robots: {
    url: string;
    found: boolean;
    status?: number;
    disallowPaths: string[];
    allowPaths: string[];
    sitemapUrls: string[];
    adminOrSensitiveDisallows: string[];
  };
  sitemap: {
    urlsChecked: string[];
    found: boolean;
    discoveredUrls: string[];
  };
  categorizedPages: Record<string, string[]>;
  inspectedResources: InspectedFrontendResource[];
  apiDiscovery: DiscoveredApiReference[];
  pages: CrawledPageReport[];
}

export interface ScanModulePayload {
  module: string;
  summary: string;
  findings: ScanFindingItem[];
  data: Record<string, unknown>;
}

export interface PublicScanItem {
  id: string;
  url: string;
  host: string;
  status: 'RUNNING' | 'COMPLETED' | 'FAILED';
  overallRiskScore: number | null;
  modules?: ScanModulePayload[];
  error: string | null;
  startedAt: string;
  completedAt: string | null;
}

export interface AssessmentResultsPayload {
  results: Array<{
    id: string;
    module: string;
    data: ScanModulePayload & { results?: unknown };
    createdAt: string;
    scanJob: { id: string; method: TestMethod; status: string; finishedAt: string | null };
  }>;
  findings: Array<{
    id: string;
    title: string;
    description: string;
    severity: ScanSeverity;
    confidence: string;
    status: string;
    recommendation: string;
    affectedComponent: string;
    createdAt: string;
  }>;
}
