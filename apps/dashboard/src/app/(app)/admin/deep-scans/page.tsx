'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, CheckCircle2, ClipboardCheck, Play, Plus, Settings2, Trash2, XCircle } from 'lucide-react';
import * as React from 'react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { EmptyState, FormError, PageHeader } from '@/components/ui/feedback';
import { Field, Input, Textarea } from '@/components/ui/form';
import { api } from '@/lib/api';

type OrganizationItem = { id: string; name: string };
type MaskedConfig = {
  requestId: string;
  passiveScanId: string | null;
  sqlInjectionEnabled: boolean;
  xssReflectionEnabled: boolean;
  ssrfCallbackEnabled: boolean;
  apiAuthzEnabled: boolean;
  databaseMetadataEnabled: boolean;
  paymentPriceIntegrityEnabled?: boolean;
  activeTamperingAuthorized?: boolean;
  mutatingAuthzTestsAuthorized?: boolean;
  tokenCapabilityEnabled?: boolean;
  domXssEnabled?: boolean;
  csrfActiveEnabled?: boolean;
  openRedirectActiveEnabled?: boolean;
  injectionProbesEnabled?: boolean;
  xxeProbeEnabled?: boolean;
  fileUploadProbeEnabled?: boolean;
  passwordResetChecksEnabled?: boolean;
  webhookSecurityTestsEnabled?: boolean;
  couponAbuseTestEnabled?: boolean;
  raceConditionTestEnabled?: boolean;
  graphqlAuthzTestsEnabled?: boolean;
  rateLimitProbeEnabled?: boolean;
  sriCheckEnabled?: boolean;
  scriptChangeMonitorEnabled?: boolean;
  dependencyCveCheckEnabled?: boolean;
  techFingerprintEnabled?: boolean;
  subdomainEnumEnabled?: boolean;
  storedXssEnabled?: boolean;
  clickjackingActiveEnabled?: boolean;
  refundAbuseTestEnabled?: boolean;
  workflowBypassTestEnabled?: boolean;
  runMode?: 'PASSIVE' | 'SAFE_ACTIVE' | 'FULL';
  fullTierModules?: string[];
  approvedScope: string[];
  dbConnectionTimeoutMs: number;
  ssrfCallbackServiceConfigured: boolean;
  apiAuthz: {
    configured: boolean;
    authType?: 'BEARER' | 'COOKIE' | 'API_KEY' | 'BASIC' | 'SESSION_LOGIN';
    unauthenticatedPath?: string;
    ownerResourcePath?: string;
    crossTenantResourcePath?: string;
    endpoints?: string[];
    customHeaders?: Record<string, string>;
    accountAEmail?: string | null;
    hasAccountAPassword?: boolean;
    accountBEmail?: string | null;
    hasAccountBPassword?: boolean;
    ownerTokenMask?: string | null;
    otherTenantTokenMask?: string | null;
    loginPath?: string | null;
    loginEmailField?: string | null;
    loginPasswordField?: string | null;
    loginExtraFields?: Record<string, string>;
    loginTokenJsonPath?: string | null;
    loginTokenHeaderName?: string | null;
    mutatingWriteMethod?: 'POST' | 'PUT' | 'PATCH' | null;
    mutatingCanaryFieldName?: string | null;
    adminOnlyEndpointPath?: string | null;
    passwordResetRequestPath?: string | null;
    passwordResetEmailField?: string | null;
    webhookEndpointPath?: string | null;
    webhookSignatureHeaderName?: string | null;
    couponApplyPath?: string | null;
    couponTestCode?: string | null;
    couponCodeFieldName?: string | null;
    graphqlEndpointPath?: string | null;
    graphqlCrossTenantOperation?: string | null;
    graphqlCrossTenantOperationIsMutation?: boolean;
    graphqlAdminOperation?: string | null;
    graphqlAdminOperationIsMutation?: boolean;
    storedXssSubmitPath?: string | null;
    storedXssViewPath?: string | null;
    storedXssFieldName?: string | null;
    sqlInjectionPostPath?: string | null;
    sqlInjectionPostField?: string | null;
    refundRequestPath?: string | null;
    refundTestOrderReference?: string | null;
    refundOrderFieldName?: string | null;
    refundAmountFieldName?: string | null;
    refundOrderTotal?: number | null;
    workflowLaterStepPath?: string | null;
    workflowLaterStepMethod?: 'POST' | 'PUT' | 'PATCH' | null;
  };
  dbMetadata: {
    configured: boolean;
    approvedHostPort?: string;
    timeoutMs?: number;
  };
};

type CredentialVerificationSummary = {
  configured: boolean;
  authType: string;
  accountA: { configured: boolean; email: string | null; hasPassword: boolean; tokenMask: string | null; status: string; detail: string };
  accountB: { configured: boolean; email: string | null; hasPassword: boolean; tokenMask: string | null; status: string; detail: string };
  browserAuth?: { status: string; detail: string };
  autoLogin?: { accountA?: { success: boolean; error?: string }; accountB?: { success: boolean; error?: string } };
};

function CredentialVerificationCard({ data, title }: { data: CredentialVerificationSummary; title: string }) {
  const iconFor = (status: string) => {
    if (status === 'VERIFIED' || status === 'AUTHENTICATED') return <CheckCircle2 className="size-4 shrink-0 text-ok" />;
    if (status === 'FAILED') return <XCircle className="size-4 shrink-0 text-danger" />;
    return <AlertTriangle className="size-4 shrink-0 text-warn" />;
  };
  const badgeTone = (status: string) =>
    status === 'VERIFIED' || status === 'AUTHENTICATED' ? 'ok' : status === 'FAILED' ? 'danger' : 'warn';

  return (
    <div className="space-y-2 rounded-md border border-border bg-bg p-3 text-xs">
      <div className="flex items-center justify-between gap-2">
        <span className="font-semibold text-fg">{title}</span>
        <Badge tone="neutral">Auth: {data.authType}</Badge>
      </div>
      <div className="grid gap-2 md:grid-cols-2">
        <div className="flex items-start gap-2 rounded border border-border/70 bg-card/60 p-2.5">
          {iconFor(data.accountA.status)}
          <div className="min-w-0 space-y-0.5">
            <div className="flex items-center gap-1.5 font-medium text-fg">
              <span>Account A</span>
              <Badge tone={badgeTone(data.accountA.status)}>{data.accountA.status.replaceAll('_', ' ')}</Badge>
            </div>
            <p className="text-[11px] text-muted">
              {data.accountA.email ? `Email: ${data.accountA.email}` : 'No email'} · {data.accountA.hasPassword ? 'Password saved' : 'No password'} · {data.accountA.tokenMask ? `Token: ${data.accountA.tokenMask}` : 'No token'}
            </p>
            <p className="text-[11px] text-muted">{data.accountA.detail}</p>
          </div>
        </div>
        <div className="flex items-start gap-2 rounded border border-border/70 bg-card/60 p-2.5">
          {iconFor(data.accountB.status)}
          <div className="min-w-0 space-y-0.5">
            <div className="flex items-center gap-1.5 font-medium text-fg">
              <span>Account B</span>
              <Badge tone={badgeTone(data.accountB.status)}>{data.accountB.status.replaceAll('_', ' ')}</Badge>
            </div>
            <p className="text-[11px] text-muted">
              {data.accountB.email ? `Email: ${data.accountB.email}` : 'No email'} · {data.accountB.hasPassword ? 'Password saved' : 'No password'} · {data.accountB.tokenMask ? `Token: ${data.accountB.tokenMask}` : 'No token'}
            </p>
            <p className="text-[11px] text-muted">{data.accountB.detail}</p>
          </div>
        </div>
      </div>
      {data.autoLogin && (
        <div className="rounded border border-border/70 bg-card/60 p-2.5 text-[11px] text-muted">
          <span className="font-medium text-fg">Auto sign-in: </span>
          {data.autoLogin.accountA && (
            <span>Account A {data.autoLogin.accountA.success ? 'refreshed a fresh token' : `failed (${data.autoLogin.accountA.error ?? 'unknown error'})`}</span>
          )}
          {data.autoLogin.accountB && (
            <span>{data.autoLogin.accountA ? ' · ' : ''}Account B {data.autoLogin.accountB.success ? 'refreshed a fresh token' : `failed (${data.autoLogin.accountB.error ?? 'unknown error'})`}</span>
          )}
        </div>
      )}
      {data.browserAuth && (
        <div className="flex items-start gap-2 rounded border border-border/70 bg-card/60 p-2.5">
          {iconFor(data.browserAuth.status)}
          <div className="min-w-0 space-y-0.5">
            <div className="flex items-center gap-1.5 font-medium text-fg">
              <span>Browser Engine Auth</span>
              <Badge tone={badgeTone(data.browserAuth.status)}>{data.browserAuth.status.replaceAll('_', ' ')}</Badge>
            </div>
            <p className="text-[11px] text-muted">{data.browserAuth.detail}</p>
          </div>
        </div>
      )}
    </div>
  );
}

type ReviewItem = {
  id: string;
  organizationId: string;
  organizationName?: string;
  companyName: string;
  contactName: string;
  contactEmail: string;
  websiteUrl: string;
  websiteHost: string;
  requestedScope: string[];
  requestedModules: string[];
  documentEmailSent: boolean;
  documentReference: string | null;
  documentsReceived: boolean;
  status: string;
  reviewNotes: string | null;
  createdAt: string;
  securityConfig?: MaskedConfig;
  passiveScan?: { id: string; status: string; overallRiskScore: number | null; completedAt: string | null; error: string | null } | null;
  discoveredApiEndpoints?: string[];
  latestRun?: {
    id: string;
    status: string;
    startedAt: string;
    completedAt: string | null;
    error: string | null;
    results?: {
      overallAssessmentStatus?: string;
      summary?: string;
      liveProgress?: Array<{ stage: string; label: string; status: string }>;
      credentialVerification?: CredentialVerificationSummary;
      moduleStatuses?: Array<{ module: string; label: string; status: string; summary: string; findingCount: number }>;
      findings?: Array<{ code: string; title: string; severity: string; classification?: string; confidence?: string; description?: string; recommendation?: string; attackerNarrative?: string }>;
      riskRating?: string;
      postureScore?: number;
      executiveNarrative?: string;
    } | null;
  } | null;
};

const EXECUTABLE_MODULES = [
  'PASSIVE_WEBSITE_SCAN', 'SQL_INJECTION_SAFE', 'XSS_REFLECTION_SAFE', 'SSRF_CALLBACK_SAFE', 'API_SECURITY',
  'DATABASE_METADATA', 'PAYMENT_PRICE_INTEGRITY', 'TOKEN_API_CAPABILITY', 'DOM_XSS_BROWSER', 'PAYMENT_ACTIVE_TAMPERING',
  'CSRF_ACTIVE_SAFE', 'OPEN_REDIRECT_ACTIVE_SAFE', 'INJECTION_PROBES_SAFE', 'XXE_PROBE_SAFE', 'FILE_UPLOAD_PROBE_SAFE',
  'MUTATING_AUTHZ_TESTS', 'PASSWORD_RESET_CHECKS_SAFE',
];

const MODULE_LABELS: Record<string, string> = {
  PASSIVE_WEBSITE_SCAN: 'Passive website scan',
  SQL_INJECTION_SAFE: 'Bounded SQL injection checks',
  XSS_REFLECTION_SAFE: 'Safe reflected XSS checks (inert payload only)',
  SSRF_CALLBACK_SAFE: 'SSRF callback verification (external callback only)',
  API_SECURITY: 'Read-only API authentication and IDOR checks',
  DATABASE_METADATA: 'Read-only PostgreSQL metadata review',
  PAYMENT_PRICE_INTEGRITY: 'Payment & Price Integrity Assessment',
  TOKEN_API_CAPABILITY: 'Token / API capability sweep',
  DOM_XSS_BROWSER: 'Browser DOM-based XSS detection',
  PAYMENT_ACTIVE_TAMPERING: 'Active cart tampering (state-changing, staging only)',
  CSRF_ACTIVE_SAFE: 'Active CSRF token-binding verification',
  OPEN_REDIRECT_ACTIVE_SAFE: 'Active open-redirect confirmation',
  INJECTION_PROBES_SAFE: 'Template/command injection probes (bounded, non-destructive)',
  XXE_PROBE_SAFE: 'XXE out-of-band verification',
  FILE_UPLOAD_PROBE_SAFE: 'Insecure file-upload acceptance/exposure check',
  MUTATING_AUTHZ_TESTS: 'Mutating authorization tests (BOLA write, mass assignment, privilege escalation, BFLA — state-changing, staging only)',
  PASSWORD_RESET_CHECKS_SAFE: 'Password-reset flow checks (enumeration, host-header injection, token shape)',
  PAYMENT_WEBHOOK_SECURITY_TESTS: 'Webhook signature & replay acceptance tests (state-changing, staging only)',
  PAYMENT_COUPON_ABUSE_TEST: 'Coupon double-redemption test (state-changing, staging only)',
  PAYMENT_RACE_CONDITION_TEST: 'Coupon race-condition test (state-changing, staging only)',
  AUTHENTICATION: 'Authentication (not implemented)',
  CONFIGURATION: 'Backend configuration (not implemented)',
  TLS_HEADERS: 'TLS and headers (covered by passive scan)',
  WEBSITE_CRAWL: 'Website crawl (covered by passive scan)',
};

function AdminSecurityConfigPanel({ item, onUpdated }: { item: ReviewItem; onUpdated: () => Promise<void> }) {
  const cfg = item.securityConfig;
  const [sqlInjectionEnabled, setSqlInjectionEnabled] = React.useState(cfg?.sqlInjectionEnabled ?? false);
  const [xssReflectionEnabled, setXssReflectionEnabled] = React.useState(cfg?.xssReflectionEnabled ?? false);
  const [ssrfCallbackEnabled, setSsrfCallbackEnabled] = React.useState(cfg?.ssrfCallbackEnabled ?? false);
  const [apiAuthzEnabled, setApiAuthzEnabled] = React.useState(cfg?.apiAuthzEnabled ?? false);
  const [databaseMetadataEnabled, setDatabaseMetadataEnabled] = React.useState(cfg?.databaseMetadataEnabled ?? false);
  const [paymentPriceIntegrityEnabled, setPaymentPriceIntegrityEnabled] = React.useState(cfg?.paymentPriceIntegrityEnabled ?? false);
  const [activeTamperingAuthorized, setActiveTamperingAuthorized] = React.useState(cfg?.activeTamperingAuthorized ?? false);
  const [mutatingAuthzTestsAuthorized, setMutatingAuthzTestsAuthorized] = React.useState(cfg?.mutatingAuthzTestsAuthorized ?? false);
  const [tokenCapabilityEnabled, setTokenCapabilityEnabled] = React.useState(cfg?.tokenCapabilityEnabled ?? false);
  const [domXssEnabled, setDomXssEnabled] = React.useState(cfg?.domXssEnabled ?? false);
  const [csrfActiveEnabled, setCsrfActiveEnabled] = React.useState(cfg?.csrfActiveEnabled ?? false);
  const [openRedirectActiveEnabled, setOpenRedirectActiveEnabled] = React.useState(cfg?.openRedirectActiveEnabled ?? false);
  const [injectionProbesEnabled, setInjectionProbesEnabled] = React.useState(cfg?.injectionProbesEnabled ?? false);
  const [xxeProbeEnabled, setXxeProbeEnabled] = React.useState(cfg?.xxeProbeEnabled ?? false);
  const [fileUploadProbeEnabled, setFileUploadProbeEnabled] = React.useState(cfg?.fileUploadProbeEnabled ?? false);
  const [passwordResetChecksEnabled, setPasswordResetChecksEnabled] = React.useState(cfg?.passwordResetChecksEnabled ?? false);
  const [webhookSecurityTestsEnabled, setWebhookSecurityTestsEnabled] = React.useState(cfg?.webhookSecurityTestsEnabled ?? false);
  const [couponAbuseTestEnabled, setCouponAbuseTestEnabled] = React.useState(cfg?.couponAbuseTestEnabled ?? false);
  const [raceConditionTestEnabled, setRaceConditionTestEnabled] = React.useState(cfg?.raceConditionTestEnabled ?? false);
  const [graphqlAuthzTestsEnabled, setGraphqlAuthzTestsEnabled] = React.useState(cfg?.graphqlAuthzTestsEnabled ?? false);
  const [rateLimitProbeEnabled, setRateLimitProbeEnabled] = React.useState(cfg?.rateLimitProbeEnabled ?? false);
  const [sriCheckEnabled, setSriCheckEnabled] = React.useState(cfg?.sriCheckEnabled ?? false);
  const [scriptChangeMonitorEnabled, setScriptChangeMonitorEnabled] = React.useState(cfg?.scriptChangeMonitorEnabled ?? false);
  const [dependencyCveCheckEnabled, setDependencyCveCheckEnabled] = React.useState(cfg?.dependencyCveCheckEnabled ?? false);
  const [techFingerprintEnabled, setTechFingerprintEnabled] = React.useState(cfg?.techFingerprintEnabled ?? false);
  const [subdomainEnumEnabled, setSubdomainEnumEnabled] = React.useState(cfg?.subdomainEnumEnabled ?? false);
  const [storedXssEnabled, setStoredXssEnabled] = React.useState(cfg?.storedXssEnabled ?? false);
  const [clickjackingActiveEnabled, setClickjackingActiveEnabled] = React.useState(cfg?.clickjackingActiveEnabled ?? false);
  const [refundAbuseTestEnabled, setRefundAbuseTestEnabled] = React.useState(cfg?.refundAbuseTestEnabled ?? false);
  const [workflowBypassTestEnabled, setWorkflowBypassTestEnabled] = React.useState(cfg?.workflowBypassTestEnabled ?? false);
  const [approvedScopeText, setApprovedScopeText] = React.useState((cfg?.approvedScope ?? [item.websiteHost]).join(', '));
  const [dbTimeoutMs, setDbTimeoutMs] = React.useState(cfg?.dbConnectionTimeoutMs ?? 5000);
  const [editCompanyName, setEditCompanyName] = React.useState(item.companyName);
  const [editContactName, setEditContactName] = React.useState(item.contactName);
  const [editContactEmail, setEditContactEmail] = React.useState(item.contactEmail);
  const [editDocRef, setEditDocRef] = React.useState(item.documentReference ?? '');

  const [authType, setAuthType] = React.useState<'BEARER' | 'COOKIE' | 'API_KEY' | 'BASIC' | 'SESSION_LOGIN'>(cfg?.apiAuthz.authType ?? 'BEARER');
  const [unauthenticatedPath, setUnauthenticatedPath] = React.useState(cfg?.apiAuthz.unauthenticatedPath ?? '/api/me');
  const [ownerResourcePath, setOwnerResourcePath] = React.useState(cfg?.apiAuthz.ownerResourcePath ?? '');
  const [crossTenantResourcePath, setCrossTenantResourcePath] = React.useState(cfg?.apiAuthz.crossTenantResourcePath ?? '');
  const [endpointsText, setEndpointsText] = React.useState((cfg?.apiAuthz.endpoints ?? []).join(', '));
  const [customHeadersText, setCustomHeadersText] = React.useState(
    Object.entries(cfg?.apiAuthz.customHeaders ?? {})
      .map(([k, v]) => `${k}: ${v}`)
      .join('\n'),
  );
  const [accountAEmail, setAccountAEmail] = React.useState(cfg?.apiAuthz.accountAEmail ?? '');
  const [accountAPassword, setAccountAPassword] = React.useState('');
  const [accountBEmail, setAccountBEmail] = React.useState(cfg?.apiAuthz.accountBEmail ?? '');
  const [accountBPassword, setAccountBPassword] = React.useState('');
  const [ownerBearerToken, setOwnerBearerToken] = React.useState('');
  const [otherTenantBearerToken, setOtherTenantBearerToken] = React.useState('');
  const [loginPath, setLoginPath] = React.useState(cfg?.apiAuthz.loginPath ?? '');
  const [loginEmailField, setLoginEmailField] = React.useState(cfg?.apiAuthz.loginEmailField ?? 'email');
  const [loginPasswordField, setLoginPasswordField] = React.useState(cfg?.apiAuthz.loginPasswordField ?? 'password');
  const [loginExtraFieldsText, setLoginExtraFieldsText] = React.useState(
    Object.entries(cfg?.apiAuthz.loginExtraFields ?? {}).map(([k, v]) => `${k}: ${v}`).join('\n'),
  );
  const [loginTokenJsonPath, setLoginTokenJsonPath] = React.useState(cfg?.apiAuthz.loginTokenJsonPath ?? '');
  const [loginTokenHeaderName, setLoginTokenHeaderName] = React.useState(cfg?.apiAuthz.loginTokenHeaderName ?? '');
  const [mutatingWriteMethod, setMutatingWriteMethod] = React.useState<'POST' | 'PUT' | 'PATCH'>(cfg?.apiAuthz.mutatingWriteMethod ?? 'PATCH');
  const [mutatingCanaryFieldName, setMutatingCanaryFieldName] = React.useState(cfg?.apiAuthz.mutatingCanaryFieldName ?? '');
  const [adminOnlyEndpointPath, setAdminOnlyEndpointPath] = React.useState(cfg?.apiAuthz.adminOnlyEndpointPath ?? '');
  const [passwordResetRequestPath, setPasswordResetRequestPath] = React.useState(cfg?.apiAuthz.passwordResetRequestPath ?? '');
  const [passwordResetEmailField, setPasswordResetEmailField] = React.useState(cfg?.apiAuthz.passwordResetEmailField ?? 'email');
  const [webhookEndpointPath, setWebhookEndpointPath] = React.useState(cfg?.apiAuthz.webhookEndpointPath ?? '');
  const [webhookSignatureHeaderName, setWebhookSignatureHeaderName] = React.useState(cfg?.apiAuthz.webhookSignatureHeaderName ?? '');
  const [couponApplyPath, setCouponApplyPath] = React.useState(cfg?.apiAuthz.couponApplyPath ?? '');
  const [couponTestCode, setCouponTestCode] = React.useState(cfg?.apiAuthz.couponTestCode ?? '');
  const [couponCodeFieldName, setCouponCodeFieldName] = React.useState(cfg?.apiAuthz.couponCodeFieldName ?? '');
  const [graphqlEndpointPath, setGraphqlEndpointPath] = React.useState(cfg?.apiAuthz.graphqlEndpointPath ?? '');
  const [graphqlCrossTenantOperation, setGraphqlCrossTenantOperation] = React.useState(cfg?.apiAuthz.graphqlCrossTenantOperation ?? '');
  const [graphqlCrossTenantOperationIsMutation, setGraphqlCrossTenantOperationIsMutation] = React.useState(cfg?.apiAuthz.graphqlCrossTenantOperationIsMutation ?? false);
  const [graphqlAdminOperation, setGraphqlAdminOperation] = React.useState(cfg?.apiAuthz.graphqlAdminOperation ?? '');
  const [graphqlAdminOperationIsMutation, setGraphqlAdminOperationIsMutation] = React.useState(cfg?.apiAuthz.graphqlAdminOperationIsMutation ?? false);
  const [storedXssSubmitPath, setStoredXssSubmitPath] = React.useState(cfg?.apiAuthz.storedXssSubmitPath ?? '');
  const [storedXssViewPath, setStoredXssViewPath] = React.useState(cfg?.apiAuthz.storedXssViewPath ?? '');
  const [storedXssFieldName, setStoredXssFieldName] = React.useState(cfg?.apiAuthz.storedXssFieldName ?? '');
  const [sqlInjectionPostPath, setSqlInjectionPostPath] = React.useState(cfg?.apiAuthz.sqlInjectionPostPath ?? '');
  const [sqlInjectionPostField, setSqlInjectionPostField] = React.useState(cfg?.apiAuthz.sqlInjectionPostField ?? '');
  const [refundRequestPath, setRefundRequestPath] = React.useState(cfg?.apiAuthz.refundRequestPath ?? '');
  const [refundTestOrderReference, setRefundTestOrderReference] = React.useState(cfg?.apiAuthz.refundTestOrderReference ?? '');
  const [refundOrderFieldName, setRefundOrderFieldName] = React.useState(cfg?.apiAuthz.refundOrderFieldName ?? '');
  const [refundAmountFieldName, setRefundAmountFieldName] = React.useState(cfg?.apiAuthz.refundAmountFieldName ?? '');
  const [refundOrderTotal, setRefundOrderTotal] = React.useState(cfg?.apiAuthz.refundOrderTotal != null ? String(cfg.apiAuthz.refundOrderTotal) : '');
  const [workflowLaterStepPath, setWorkflowLaterStepPath] = React.useState(cfg?.apiAuthz.workflowLaterStepPath ?? '');
  const [workflowLaterStepMethod, setWorkflowLaterStepMethod] = React.useState<'POST' | 'PUT' | 'PATCH'>(cfg?.apiAuthz.workflowLaterStepMethod ?? 'POST');

  const [dbConnectionString, setDbConnectionString] = React.useState('');
  const [showSecrets, setShowSecrets] = React.useState(true);
  const [liveCredVerification, setLiveCredVerification] = React.useState<CredentialVerificationSummary | null>(null);
  const [feedback, setFeedback] = React.useState<string | null>(null);
  const discoveredEndpoints = item.discoveredApiEndpoints ?? [];

  React.useEffect(() => {
    if (!cfg) return;
    setSqlInjectionEnabled(cfg.sqlInjectionEnabled);
    setXssReflectionEnabled(cfg.xssReflectionEnabled);
    setSsrfCallbackEnabled(cfg.ssrfCallbackEnabled);
    setApiAuthzEnabled(cfg.apiAuthzEnabled);
    setDatabaseMetadataEnabled(cfg.databaseMetadataEnabled);
    setPaymentPriceIntegrityEnabled(cfg.paymentPriceIntegrityEnabled ?? false);
    setActiveTamperingAuthorized(cfg.activeTamperingAuthorized ?? false);
    setMutatingAuthzTestsAuthorized(cfg.mutatingAuthzTestsAuthorized ?? false);
    setTokenCapabilityEnabled(cfg.tokenCapabilityEnabled ?? false);
    setDomXssEnabled(cfg.domXssEnabled ?? false);
    setCsrfActiveEnabled(cfg.csrfActiveEnabled ?? false);
    setOpenRedirectActiveEnabled(cfg.openRedirectActiveEnabled ?? false);
    setInjectionProbesEnabled(cfg.injectionProbesEnabled ?? false);
    setXxeProbeEnabled(cfg.xxeProbeEnabled ?? false);
    setFileUploadProbeEnabled(cfg.fileUploadProbeEnabled ?? false);
    setPasswordResetChecksEnabled(cfg.passwordResetChecksEnabled ?? false);
    setWebhookSecurityTestsEnabled(cfg.webhookSecurityTestsEnabled ?? false);
    setCouponAbuseTestEnabled(cfg.couponAbuseTestEnabled ?? false);
    setRaceConditionTestEnabled(cfg.raceConditionTestEnabled ?? false);
    setGraphqlAuthzTestsEnabled(cfg.graphqlAuthzTestsEnabled ?? false);
    setRateLimitProbeEnabled(cfg.rateLimitProbeEnabled ?? false);
    setSriCheckEnabled(cfg.sriCheckEnabled ?? false);
    setScriptChangeMonitorEnabled(cfg.scriptChangeMonitorEnabled ?? false);
    setDependencyCveCheckEnabled(cfg.dependencyCveCheckEnabled ?? false);
    setTechFingerprintEnabled(cfg.techFingerprintEnabled ?? false);
    setSubdomainEnumEnabled(cfg.subdomainEnumEnabled ?? false);
    setStoredXssEnabled(cfg.storedXssEnabled ?? false);
    setClickjackingActiveEnabled(cfg.clickjackingActiveEnabled ?? false);
    setRefundAbuseTestEnabled(cfg.refundAbuseTestEnabled ?? false);
    setWorkflowBypassTestEnabled(cfg.workflowBypassTestEnabled ?? false);
    setApprovedScopeText((cfg.approvedScope ?? [item.websiteHost]).join(', '));
    setDbTimeoutMs(cfg.dbConnectionTimeoutMs ?? 5000);
    if (cfg.apiAuthz.configured) {
      if (cfg.apiAuthz.authType) setAuthType(cfg.apiAuthz.authType);
      if (cfg.apiAuthz.unauthenticatedPath) setUnauthenticatedPath(cfg.apiAuthz.unauthenticatedPath);
      if (cfg.apiAuthz.ownerResourcePath) setOwnerResourcePath(cfg.apiAuthz.ownerResourcePath);
      if (cfg.apiAuthz.crossTenantResourcePath) setCrossTenantResourcePath(cfg.apiAuthz.crossTenantResourcePath);
      setEndpointsText((cfg.apiAuthz.endpoints ?? []).join(', '));
      if (cfg.apiAuthz.customHeaders) {
        setCustomHeadersText(
          Object.entries(cfg.apiAuthz.customHeaders)
            .map(([k, v]) => `${k}: ${v}`)
            .join('\n'),
        );
      }
      setAccountAEmail(cfg.apiAuthz.accountAEmail ?? '');
      setAccountBEmail(cfg.apiAuthz.accountBEmail ?? '');
      setLoginPath(cfg.apiAuthz.loginPath ?? '');
      setLoginEmailField(cfg.apiAuthz.loginEmailField ?? 'email');
      setLoginPasswordField(cfg.apiAuthz.loginPasswordField ?? 'password');
      setLoginExtraFieldsText(Object.entries(cfg.apiAuthz.loginExtraFields ?? {}).map(([k, v]) => `${k}: ${v}`).join('\n'));
      setLoginTokenJsonPath(cfg.apiAuthz.loginTokenJsonPath ?? '');
      setLoginTokenHeaderName(cfg.apiAuthz.loginTokenHeaderName ?? '');
      setMutatingWriteMethod(cfg.apiAuthz.mutatingWriteMethod ?? 'PATCH');
      setMutatingCanaryFieldName(cfg.apiAuthz.mutatingCanaryFieldName ?? '');
      setAdminOnlyEndpointPath(cfg.apiAuthz.adminOnlyEndpointPath ?? '');
      setPasswordResetRequestPath(cfg.apiAuthz.passwordResetRequestPath ?? '');
      setPasswordResetEmailField(cfg.apiAuthz.passwordResetEmailField ?? 'email');
      setWebhookEndpointPath(cfg.apiAuthz.webhookEndpointPath ?? '');
      setWebhookSignatureHeaderName(cfg.apiAuthz.webhookSignatureHeaderName ?? '');
      setCouponApplyPath(cfg.apiAuthz.couponApplyPath ?? '');
      setCouponTestCode(cfg.apiAuthz.couponTestCode ?? '');
      setCouponCodeFieldName(cfg.apiAuthz.couponCodeFieldName ?? '');
      setGraphqlEndpointPath(cfg.apiAuthz.graphqlEndpointPath ?? '');
      setGraphqlCrossTenantOperation(cfg.apiAuthz.graphqlCrossTenantOperation ?? '');
      setGraphqlCrossTenantOperationIsMutation(cfg.apiAuthz.graphqlCrossTenantOperationIsMutation ?? false);
      setGraphqlAdminOperation(cfg.apiAuthz.graphqlAdminOperation ?? '');
      setGraphqlAdminOperationIsMutation(cfg.apiAuthz.graphqlAdminOperationIsMutation ?? false);
      setStoredXssSubmitPath(cfg.apiAuthz.storedXssSubmitPath ?? '');
      setStoredXssViewPath(cfg.apiAuthz.storedXssViewPath ?? '');
      setStoredXssFieldName(cfg.apiAuthz.storedXssFieldName ?? '');
      setSqlInjectionPostPath(cfg.apiAuthz.sqlInjectionPostPath ?? '');
      setSqlInjectionPostField(cfg.apiAuthz.sqlInjectionPostField ?? '');
      setRefundRequestPath(cfg.apiAuthz.refundRequestPath ?? '');
      setRefundTestOrderReference(cfg.apiAuthz.refundTestOrderReference ?? '');
      setRefundOrderFieldName(cfg.apiAuthz.refundOrderFieldName ?? '');
      setRefundAmountFieldName(cfg.apiAuthz.refundAmountFieldName ?? '');
      setRefundOrderTotal(cfg.apiAuthz.refundOrderTotal != null ? String(cfg.apiAuthz.refundOrderTotal) : '');
      setWorkflowLaterStepPath(cfg.apiAuthz.workflowLaterStepPath ?? '');
      setWorkflowLaterStepMethod(cfg.apiAuthz.workflowLaterStepMethod ?? 'POST');
    }
  }, [cfg, item.websiteHost]);

  const autoFillFromPublicScan = () => {
    if (!discoveredEndpoints.length) return;
    const authCandidate =
      discoveredEndpoints.find((p) => /\/(me|user|account|profile|session|auth)\b/i.test(p)) ??
      discoveredEndpoints[0]!;
    const resourceCandidate =
      discoveredEndpoints.find((p) => /\/(order|orders|record|records|item|items|invoice|invoices|payment|payments|cart|tenant|profile|account)\b/i.test(p)) ??
      discoveredEndpoints[Math.min(1, discoveredEndpoints.length - 1)]!;
    setEndpointsText(discoveredEndpoints.join(', '));
    setUnauthenticatedPath(authCandidate);
    setOwnerResourcePath(resourceCandidate);
    setCrossTenantResourcePath(resourceCandidate);
    setFeedback(`Auto-filled ${discoveredEndpoints.length} API endpoint(s) from public source inspection.`);
  };

  const saveConfig = useMutation({
    mutationFn: () =>
      api(`/deep-scan-requests/admin/${item.id}/config`, {
        method: 'PUT',
        org: false,
        body: {
          sqlInjectionEnabled,
          xssReflectionEnabled,
          ssrfCallbackEnabled,
          apiAuthzEnabled,
          databaseMetadataEnabled,
          paymentPriceIntegrityEnabled,
          activeTamperingAuthorized,
          mutatingAuthzTestsAuthorized,
          tokenCapabilityEnabled,
          domXssEnabled,
          csrfActiveEnabled,
          openRedirectActiveEnabled,
          injectionProbesEnabled,
          xxeProbeEnabled,
          fileUploadProbeEnabled,
          passwordResetChecksEnabled,
          webhookSecurityTestsEnabled,
          couponAbuseTestEnabled,
          raceConditionTestEnabled,
          graphqlAuthzTestsEnabled,
          rateLimitProbeEnabled,
          sriCheckEnabled,
          scriptChangeMonitorEnabled,
          dependencyCveCheckEnabled,
          techFingerprintEnabled,
          subdomainEnumEnabled,
          storedXssEnabled,
          clickjackingActiveEnabled,
          refundAbuseTestEnabled,
          workflowBypassTestEnabled,
          approvedScope: approvedScopeText.split(',').map((s) => s.trim()).filter(Boolean),
          dbConnectionTimeoutMs: dbTimeoutMs,
          companyName: editCompanyName.trim() || undefined,
          contactName: editContactName.trim() || undefined,
          contactEmail: editContactEmail.trim() || undefined,
          documentReference: editDocRef.trim(),
        },
      }),
    onSuccess: async () => {
      setFeedback('Security module configuration saved.');
      await onUpdated();
    },
  });

  const saveApiCreds = useMutation({
    mutationFn: () => {
      const customHeaders: Record<string, string> = {};
      for (const line of customHeadersText.split(/\r?\n/)) {
        const idx = line.indexOf(':');
        if (idx > 0) {
          const k = line.slice(0, idx).trim();
          const v = line.slice(idx + 1).trim();
          if (k && v) customHeaders[k] = v;
        }
      }
      const loginExtraFields: Record<string, string> = {};
      for (const line of loginExtraFieldsText.split(/\r?\n/)) {
        const idx = line.indexOf(':');
        if (idx > 0) {
          const k = line.slice(0, idx).trim();
          const v = line.slice(idx + 1).trim();
          if (k && v) loginExtraFields[k] = v;
        }
      }
      return api(`/deep-scan-requests/admin/${item.id}/api-credentials`, {
        method: 'PUT',
        org: false,
        body: {
          authType,
          unauthenticatedPath,
          ownerResourcePath,
          crossTenantResourcePath,
          endpoints: endpointsText.split(',').map((s) => s.trim()).filter(Boolean),
          customHeaders,
          accountAEmail: accountAEmail.trim() || undefined,
          accountAPassword: accountAPassword || undefined,
          accountBEmail: accountBEmail.trim() || undefined,
          accountBPassword: accountBPassword || undefined,
          ownerBearerToken: ownerBearerToken.trim() || undefined,
          otherTenantBearerToken: otherTenantBearerToken.trim() || undefined,
          mutatingWriteMethod,
          mutatingCanaryFieldName: mutatingCanaryFieldName.trim() || undefined,
          adminOnlyEndpointPath: adminOnlyEndpointPath.trim() || undefined,
          passwordResetRequestPath: passwordResetRequestPath.trim() || undefined,
          passwordResetEmailField: passwordResetEmailField.trim() || undefined,
          webhookEndpointPath: webhookEndpointPath.trim() || undefined,
          webhookSignatureHeaderName: webhookSignatureHeaderName.trim() || undefined,
          couponApplyPath: couponApplyPath.trim() || undefined,
          couponTestCode: couponTestCode.trim() || undefined,
          couponCodeFieldName: couponCodeFieldName.trim() || undefined,
          graphqlEndpointPath: graphqlEndpointPath.trim() || undefined,
          graphqlCrossTenantOperation: graphqlCrossTenantOperation.trim() || undefined,
          graphqlCrossTenantOperationIsMutation,
          graphqlAdminOperation: graphqlAdminOperation.trim() || undefined,
          graphqlAdminOperationIsMutation,
          storedXssSubmitPath: storedXssSubmitPath.trim() || undefined,
          storedXssViewPath: storedXssViewPath.trim() || undefined,
          storedXssFieldName: storedXssFieldName.trim() || undefined,
          sqlInjectionPostPath: sqlInjectionPostPath.trim() || undefined,
          sqlInjectionPostField: sqlInjectionPostField.trim() || undefined,
          refundRequestPath: refundRequestPath.trim() || undefined,
          refundTestOrderReference: refundTestOrderReference.trim() || undefined,
          refundOrderFieldName: refundOrderFieldName.trim() || undefined,
          refundAmountFieldName: refundAmountFieldName.trim() || undefined,
          refundOrderTotal: refundOrderTotal.trim() ? Number(refundOrderTotal) : undefined,
          workflowLaterStepPath: workflowLaterStepPath.trim() || undefined,
          workflowLaterStepMethod,
          ...(authType === 'SESSION_LOGIN'
            ? {
                loginPath: loginPath.trim() || undefined,
                loginEmailField: loginEmailField.trim() || undefined,
                loginPasswordField: loginPasswordField.trim() || undefined,
                loginExtraFields: Object.keys(loginExtraFields).length ? loginExtraFields : undefined,
                loginTokenJsonPath: loginTokenJsonPath.trim() || undefined,
                loginTokenHeaderName: loginTokenHeaderName.trim() || undefined,
              }
            : {}),
        },
      });
    },
    onSuccess: async () => {
      setAccountAPassword('');
      setAccountBPassword('');
      setOwnerBearerToken('');
      setOtherTenantBearerToken('');
      setFeedback('API credentials encrypted and saved.');
      await onUpdated();
    },
  });

  const deleteApiCreds = useMutation({
    mutationFn: () => api(`/deep-scan-requests/admin/${item.id}/api-credentials`, { method: 'DELETE', org: false }),
    onSuccess: async () => {
      setLiveCredVerification(null);
      setFeedback('API credentials deleted.');
      await onUpdated();
    },
  });

  const verifyApiCreds = useMutation({
    mutationFn: () =>
      api<{ verification: CredentialVerificationSummary }>(`/deep-scan-requests/admin/${item.id}/verify-credentials`, { method: 'POST', org: false }),
    onSuccess: (res) => {
      setLiveCredVerification(res.verification);
      setFeedback('Credential verification check completed.');
    },
    onError: (err) => setFeedback(err instanceof Error ? err.message : 'Failed to verify credentials'),
  });

  const discoverLogin = useMutation({
    mutationFn: () =>
      api<{
        discovery: {
          success: boolean;
          loginPath?: string;
          loginEmailField?: string;
          loginPasswordField?: string;
          loginTokenJsonPath?: string;
          loginTokenHeaderName?: string;
          cookieBased?: boolean;
          triedPages?: string[];
          error?: string;
        };
      }>(`/deep-scan-requests/admin/${item.id}/discover-login`, {
        method: 'POST',
        org: false,
        body: { email: accountAEmail.trim() || undefined, password: accountAPassword || undefined },
      }),
    onSuccess: async (res) => {
      const d = res.discovery;
      if (!d.success) {
        setFeedback(`Login discovery failed: ${d.error ?? 'unknown error'}${d.triedPages?.length ? ` (tried: ${d.triedPages.join(', ')})` : ''}`);
        return;
      }
      if (d.loginPath) setLoginPath(d.loginPath);
      if (d.loginEmailField) setLoginEmailField(d.loginEmailField);
      if (d.loginPasswordField) setLoginPasswordField(d.loginPasswordField);
      if (d.loginTokenJsonPath) setLoginTokenJsonPath(d.loginTokenJsonPath);
      if (d.loginTokenHeaderName) setLoginTokenHeaderName(d.loginTokenHeaderName);
      setFeedback(
        `Discovered and saved the login flow (${d.loginPath}). Click "Test saved credentials" now.${d.cookieBased ? ' Token appears to be a session cookie.' : ''}`,
      );
      await onUpdated();
    },
    onError: (err) => setFeedback(err instanceof Error ? err.message : 'Failed to discover the login flow'),
  });

  const saveDbConfig = useMutation({
    mutationFn: () =>
      api(`/deep-scan-requests/admin/${item.id}/database-config`, {
        method: 'PUT',
        org: false,
        body: { connectionString: dbConnectionString, timeoutMs: dbTimeoutMs },
      }),
    onSuccess: async () => {
      setDbConnectionString('');
      setFeedback('Read-only PostgreSQL connector encrypted and saved.');
      await onUpdated();
    },
  });

  const deleteDbConfig = useMutation({
    mutationFn: () => api(`/deep-scan-requests/admin/${item.id}/database-config`, { method: 'DELETE', org: false }),
    onSuccess: async () => {
      setFeedback('Database connector deleted.');
      await onUpdated();
    },
  });

  const isFullMode = cfg?.runMode === 'FULL';
  const [fullModeConfirmed, setFullModeConfirmed] = React.useState(false);
  const startOrchestration = useMutation({
    mutationFn: () => api(`/deep-scan-requests/admin/${item.id}/start-orchestration`, {
      method: 'POST',
      org: false,
      body: isFullMode ? { fullModeConfirmed: true, confirmedHost: item.websiteHost } : {},
    }),
    onSuccess: async () => {
      setFeedback('Orchestrated security workflow queued.');
      setFullModeConfirmed(false);
      await onUpdated();
    },
  });

  const latestRun = item.latestRun;
  const isRunActive = latestRun?.status === 'QUEUED' || latestRun?.status === 'RUNNING';

  const postureHistory = useQuery({
    queryKey: ['posture-history', item.id],
    queryFn: () => api<{ items: Array<{ runId: string; completedAt: string | null; postureScore: number; riskRating: string; confirmedCount: number; potentialCount: number }> }>(`/deep-scan-requests/admin/${item.id}/posture-history`, { org: false }),
    enabled: latestRun?.status === 'COMPLETED',
  });

  return (
    <details className="rounded-lg border border-border bg-surface-2/40 p-3">
      <summary className="flex cursor-pointer items-center justify-between text-sm font-medium text-fg">
        <span className="inline-flex items-center gap-2"><Settings2 className="size-4" /> Security testing configuration &amp; credentials</span>
        <span className="text-xs text-muted">Admin only · encrypted at rest</span>
      </summary>
      <div className="mt-4 space-y-4 border-t border-border pt-3">
        <FormError error={saveConfig.error ?? saveApiCreds.error ?? deleteApiCreds.error ?? saveDbConfig.error ?? deleteDbConfig.error ?? startOrchestration.error} />
        {feedback && <p className="text-xs text-ok">{feedback}</p>}

        {/* Module & Scope Config */}
        <div className="space-y-2 rounded-md border border-border bg-surface p-3">
          <h4 className="text-xs font-semibold uppercase tracking-wide text-muted">Module &amp; Scope Configuration</h4>
          <div className="grid gap-2 md:grid-cols-2">
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={sqlInjectionEnabled} onChange={(e) => setSqlInjectionEnabled(e.target.checked)} /> SQL Injection Testing</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={xssReflectionEnabled} onChange={(e) => setXssReflectionEnabled(e.target.checked)} /> Reflected XSS Testing</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={ssrfCallbackEnabled} onChange={(e) => setSsrfCallbackEnabled(e.target.checked)} /> SSRF Callback Verification <Badge tone={cfg?.ssrfCallbackServiceConfigured ? 'ok' : 'warn'}>{cfg?.ssrfCallbackServiceConfigured ? 'READY' : 'CONFIGURATION MISSING'}</Badge></label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={apiAuthzEnabled} onChange={(e) => setApiAuthzEnabled(e.target.checked)} /> API Auth / IDOR Testing</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={databaseMetadataEnabled} onChange={(e) => setDatabaseMetadataEnabled(e.target.checked)} /> PostgreSQL Metadata Review</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={paymentPriceIntegrityEnabled} onChange={(e) => setPaymentPriceIntegrityEnabled(e.target.checked)} /> Payment &amp; Price Integrity Assessment</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={tokenCapabilityEnabled} onChange={(e) => setTokenCapabilityEnabled(e.target.checked)} /> Token / API Capability Sweep</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={domXssEnabled} onChange={(e) => setDomXssEnabled(e.target.checked)} /> Browser DOM-based XSS Detection</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={csrfActiveEnabled} onChange={(e) => setCsrfActiveEnabled(e.target.checked)} /> Active CSRF Token-Binding Verification</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={openRedirectActiveEnabled} onChange={(e) => setOpenRedirectActiveEnabled(e.target.checked)} /> Active Open-Redirect Confirmation</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={injectionProbesEnabled} onChange={(e) => setInjectionProbesEnabled(e.target.checked)} /> Template/Command Injection Probes</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={xxeProbeEnabled} onChange={(e) => setXxeProbeEnabled(e.target.checked)} /> XXE Out-of-Band Verification</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={fileUploadProbeEnabled} onChange={(e) => setFileUploadProbeEnabled(e.target.checked)} /> Insecure File-Upload Check</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={passwordResetChecksEnabled} onChange={(e) => setPasswordResetChecksEnabled(e.target.checked)} /> Password-Reset Flow Checks</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={webhookSecurityTestsEnabled} onChange={(e) => setWebhookSecurityTestsEnabled(e.target.checked)} /> Webhook Signature &amp; Replay Tests</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={couponAbuseTestEnabled} onChange={(e) => setCouponAbuseTestEnabled(e.target.checked)} /> Coupon Double-Redemption Test</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={raceConditionTestEnabled} onChange={(e) => setRaceConditionTestEnabled(e.target.checked)} /> Coupon Race-Condition Test</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={graphqlAuthzTestsEnabled} onChange={(e) => setGraphqlAuthzTestsEnabled(e.target.checked)} /> GraphQL Authorization Boundary Tests (BOLA/BFLA)</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={rateLimitProbeEnabled} onChange={(e) => setRateLimitProbeEnabled(e.target.checked)} /> API Rate-Limit Probe (bounded, non-DoS)</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={sriCheckEnabled} onChange={(e) => setSriCheckEnabled(e.target.checked)} /> Subresource Integrity (SRI) Check</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={scriptChangeMonitorEnabled} onChange={(e) => setScriptChangeMonitorEnabled(e.target.checked)} /> Script-Change Monitoring (Magecart-style)</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={dependencyCveCheckEnabled} onChange={(e) => setDependencyCveCheckEnabled(e.target.checked)} /> Dependency / Known-CVE Matching (OSV.dev)</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={techFingerprintEnabled} onChange={(e) => setTechFingerprintEnabled(e.target.checked)} /> Technology Fingerprinting (passive)</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={subdomainEnumEnabled} onChange={(e) => setSubdomainEnumEnabled(e.target.checked)} /> Subdomain Enumeration (passive, CT logs)</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={storedXssEnabled} onChange={(e) => setStoredXssEnabled(e.target.checked)} /> Stored XSS Verification (SAFE_ACTIVE; needs submit/view paths + field)</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={clickjackingActiveEnabled} onChange={(e) => setClickjackingActiveEnabled(e.target.checked)} /> Active Clickjacking Confirmation (SAFE_ACTIVE, browser)</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={refundAbuseTestEnabled} onChange={(e) => setRefundAbuseTestEnabled(e.target.checked)} /> Refund-Logic Abuse Test (FULL; requires Active Tampering Authorized + refund config)</label>
            <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={workflowBypassTestEnabled} onChange={(e) => setWorkflowBypassTestEnabled(e.target.checked)} /> Workflow Step-Order Bypass Test (FULL; requires Active Tampering Authorized + step config)</label>
          </div>
          <div className="space-y-1 rounded-md border border-amber-600/40 bg-amber-950/20 p-2">
            <label className="flex items-center gap-2 text-xs font-medium text-amber-200">
              <input type="checkbox" checked={activeTamperingAuthorized} onChange={(e) => setActiveTamperingAuthorized(e.target.checked)} />
              Active Cart Tampering Authorized
            </label>
            <p className="text-[11px] leading-snug text-amber-200/80">
              State-changing. Only enable this if you have personally confirmed, with the website owner, that <strong>{item.websiteHost}</strong> is a
              non-production environment and that active quantity/price/discount tampering requests are authorized here. The probe is restricted to
              pre-checkout cart/basket endpoints and never touches checkout, payment, webhook, refund, or order-finalization paths regardless of this
              setting. This same confirmation also gates the Webhook Signature &amp; Replay, Coupon Double-Redemption, and Coupon Race-Condition tests
              above (same risk class) &mdash; each additionally requires its own tag ticked and its own endpoint configured below.
            </p>
          </div>
          <div className="space-y-1 rounded-md border border-amber-600/40 bg-amber-950/20 p-2">
            <label className="flex items-center gap-2 text-xs font-medium text-amber-200">
              <input type="checkbox" checked={mutatingAuthzTestsAuthorized} onChange={(e) => setMutatingAuthzTestsAuthorized(e.target.checked)} />
              Mutating Authorization Tests Authorized
            </label>
            <p className="text-[11px] leading-snug text-amber-200/80">
              State-changing. Only enable this if you have personally confirmed, with the website owner, that <strong>{item.websiteHost}</strong> is a
              non-production environment and that cross-tenant write, mass-assignment, privilege-escalation and BFLA probes against the Account A/B
              test identities are authorized here. Requires the MUTATING_AUTHZ_TESTS tag above plus a configured canary field name below. Checkout,
              payment, webhook, refund and order-finalization paths remain hard-blocked regardless of this setting. This same confirmation also gates
              any GraphQL operation below that is flagged as a mutation (GraphQL Authorization Boundary Tests tag); read-only GraphQL query operations
              do not require it.
            </p>
          </div>
          <div className="grid gap-2 md:grid-cols-2">
            <Field id={`${item.id}-cfg-company`} label="Company name"><Input value={editCompanyName} onChange={(e) => setEditCompanyName(e.target.value)} /></Field>
            <Field id={`${item.id}-cfg-contact`} label="Contact person"><Input value={editContactName} onChange={(e) => setEditContactName(e.target.value)} /></Field>
            <Field id={`${item.id}-cfg-email`} label="Business email"><Input type="email" value={editContactEmail} onChange={(e) => setEditContactEmail(e.target.value)} /></Field>
            <Field id={`${item.id}-cfg-docref`} label="Document reference"><Input value={editDocRef} onChange={(e) => setEditDocRef(e.target.value)} /></Field>
            <Field id={`${item.id}-cfg-scope`} label="Approved testing scope"><Input value={approvedScopeText} onChange={(e) => setApprovedScopeText(e.target.value)} /></Field>
            <Field id={`${item.id}-cfg-timeout`} label="DB statement timeout (ms)"><Input type="number" min={1000} max={15000} value={dbTimeoutMs} onChange={(e) => setDbTimeoutMs(Number(e.target.value))} /></Field>
          </div>
          {item.status === 'APPROVED' && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border bg-surface/60 px-2 py-1 text-[11px] text-muted">
              <span>
                Run mode: <strong className={isFullMode ? 'text-amber-300' : 'text-fg'}>{cfg?.runMode ?? 'PASSIVE'}</strong>
                {isFullMode && cfg?.fullTierModules && cfg.fullTierModules.length > 0 ? ` — ${cfg.fullTierModules.join(', ')}` : ''}
              </span>
            </div>
          )}
          {item.status === 'APPROVED' && isFullMode && !isRunActive && (
            <div className="space-y-1 rounded-md border border-red-600/50 bg-red-950/25 p-2">
              <label className="flex items-start gap-2 text-xs font-medium text-red-200">
                <input type="checkbox" className="mt-0.5" checked={fullModeConfirmed} onChange={(e) => setFullModeConfirmed(e.target.checked)} />
                <span>Active destructive/payment testing is enabled for <strong>{item.websiteHost}</strong>. Owner-approved?</span>
              </label>
              <p className="text-[11px] leading-snug text-red-200/80">
                This is a FULL-mode run: it performs state-changing payment / checkout-adjacent probes. Confirm one time, per host, that the website
                owner has authorized destructive testing on <strong>{item.websiteHost}</strong> before starting.
              </p>
            </div>
          )}
          <div className="flex flex-wrap items-center justify-end gap-2">
            <Button size="sm" variant="secondary" loading={saveConfig.isPending} onClick={() => saveConfig.mutate()}>Save details &amp; module config</Button>
            {item.status === 'APPROVED' && (
              <Button size="sm" loading={startOrchestration.isPending || isRunActive} disabled={startOrchestration.isPending || isRunActive || (isFullMode && !fullModeConfirmed)} onClick={() => startOrchestration.mutate()}>
                <Play className="size-3.5" /> {latestRun?.status === 'QUEUED' ? 'Queued...' : latestRun?.status === 'RUNNING' ? 'Scan running...' : isFullMode ? 'Start FULL-mode scan' : 'Start orchestrated scan'}
              </Button>
            )}
          </div>
          {latestRun && (
            <div className="space-y-2 rounded-md border border-border bg-surface-2/60 p-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <strong>Latest orchestrated run</strong>
                  {(() => {
                    const effective = latestRun.results?.overallAssessmentStatus ?? latestRun.status;
                    return <Badge tone={effective === 'COMPLETED' ? 'ok' : effective === 'FAILED' ? 'danger' : 'warn'}>{effective.replaceAll('_', ' ')}</Badge>;
                  })()}
                </div>
                {latestRun.status === 'COMPLETED' && (
                  <div className="flex flex-wrap items-center gap-2">
                    <a className="font-medium text-accent underline underline-offset-4" href={`/api/v1/deep-scan-requests/admin/runs/${latestRun.id}/report.pdf`}>
                      Download PDF
                    </a>
                    <a className="font-medium text-accent underline underline-offset-4" href={`/api/v1/deep-scan-requests/admin/runs/${latestRun.id}/report.json`}>
                      JSON
                    </a>
                    <a className="font-medium text-accent underline underline-offset-4" href={`/api/v1/deep-scan-requests/admin/runs/${latestRun.id}/report.sarif`}>
                      SARIF
                    </a>
                  </div>
                )}
              </div>
              <p className="text-[11px] text-muted">
                Started: {new Date(latestRun.startedAt).toLocaleString()}
                {latestRun.completedAt ? ` · Completed: ${new Date(latestRun.completedAt).toLocaleString()}` : ' · Running in background...'}
              </p>
              {latestRun.error && <p className="text-danger">{latestRun.error}</p>}
              {latestRun.results?.liveProgress && latestRun.results.liveProgress.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {latestRun.results.liveProgress.map((step) => (
                    <Badge key={step.stage} tone={step.status === 'COMPLETED' ? 'ok' : step.status === 'FAILED' || step.status === 'BLOCKED' ? 'danger' : step.status === 'RUNNING' || step.status === 'PARTIALLY_COMPLETED' ? 'warn' : 'neutral'}>
                      {step.label}: {step.status.replaceAll('_', ' ')}
                    </Badge>
                  ))}
                </div>
              )}
              {latestRun.results?.riskRating && (
                <div className="rounded-md border border-border bg-surface p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[11px] font-semibold uppercase tracking-wide text-muted">Overall risk</span>
                    <Badge tone={latestRun.results.riskRating === 'CRITICAL' || latestRun.results.riskRating === 'HIGH' ? 'danger' : latestRun.results.riskRating === 'MEDIUM' ? 'warn' : 'ok'}>{latestRun.results.riskRating}</Badge>
                    {typeof latestRun.results.postureScore === 'number' && <span className="text-[11px] text-muted">Security posture {latestRun.results.postureScore}/100</span>}
                  </div>
                  {latestRun.results.executiveNarrative && <p className="mt-2 text-fg">{latestRun.results.executiveNarrative}</p>}
                </div>
              )}
              {postureHistory.data && postureHistory.data.items.length > 1 && (
                <div className="rounded-md border border-border bg-surface p-3">
                  <span className="text-[11px] font-semibold uppercase tracking-wide text-muted">Posture score history</span>
                  <table className="mt-2 w-full text-left text-[11px]">
                    <thead className="text-muted">
                      <tr><th className="pr-3">Completed</th><th className="pr-3">Score</th><th className="pr-3">Risk</th><th>Confirmed / Potential</th></tr>
                    </thead>
                    <tbody>
                      {postureHistory.data.items.map((run) => (
                        <tr key={run.runId} className={run.runId === latestRun.id ? 'font-medium text-fg' : 'text-muted'}>
                          <td className="pr-3">{run.completedAt ? new Date(run.completedAt).toLocaleString() : '—'}</td>
                          <td className="pr-3">{run.postureScore}/100</td>
                          <td className="pr-3">{run.riskRating}</td>
                          <td>{run.confirmedCount} / {run.potentialCount}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {latestRun.results?.summary && <p className="text-fg">{latestRun.results.summary}</p>}
              {latestRun.results?.findings && latestRun.results.findings.length > 0 && (
                <div className="space-y-2">
                  <strong>Findings ({latestRun.results.findings.length})</strong>
                  {latestRun.results.findings.map((f, i) => (
                    <details key={f.code + i} className="rounded-md border border-border bg-surface p-2">
                      <summary className="flex cursor-pointer flex-wrap items-center gap-2">
                        <Badge tone={f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'danger' : f.severity === 'MEDIUM' ? 'warn' : 'neutral'}>{f.severity}</Badge>
                        {f.classification && <Badge tone={f.classification === 'CONFIRMED' ? 'danger' : f.classification === 'POTENTIAL' ? 'warn' : 'neutral'}>{f.classification}</Badge>}
                        <span className="font-medium text-fg">{f.title}</span>
                      </summary>
                      {f.description && <p className="mt-2 text-muted">{f.description}</p>}
                      {f.attackerNarrative && <p className="mt-1 text-fg"><strong>What an attacker can do:</strong> {f.attackerNarrative}</p>}
                      {f.recommendation && <p className="mt-1 text-fg"><strong>Fix:</strong> {f.recommendation}</p>}
                    </details>
                  ))}
                </div>
              )}
              {latestRun.results?.moduleStatuses && latestRun.results.moduleStatuses.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {latestRun.results.moduleStatuses.map((mod) => (
                    <Badge key={mod.module} tone={mod.status === 'COMPLETED' || mod.status === 'READY' ? 'ok' : mod.status === 'FAILED' || mod.status === 'ERROR' ? 'danger' : mod.status === 'CONFIGURATION_MISSING' || mod.status === 'NOT_VERIFIED' || mod.status === 'RUNNING' ? 'warn' : 'neutral'}>
                      {mod.label}: {mod.status.replaceAll('_', ' ')} ({mod.findingCount})
                    </Badge>
                  ))}
                </div>
              )}
              {latestRun.results?.credentialVerification && (
                <CredentialVerificationCard
                  data={latestRun.results.credentialVerification}
                  title="Test Account, Password & Token Verification"
                />
              )}
            </div>
          )}
        </div>

        {/* API Auth / IDOR Admin Credentials */}
        <div className="space-y-2 rounded-md border border-border bg-surface p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h4 className="text-xs font-semibold uppercase tracking-wide text-muted">API Authentication / IDOR Credentials</h4>
            <div className="flex items-center gap-2">
              <label className="flex items-center gap-1.5 text-xs text-muted">
                <input type="checkbox" checked={showSecrets} onChange={(e) => setShowSecrets(e.target.checked)} /> Show passwords &amp; tokens
              </label>
              {discoveredEndpoints.length === 0 && (!ownerResourcePath.trim() || !crossTenantResourcePath.trim()) && (
            <div className="rounded-md border border-warn/50 bg-warn-soft p-3 text-xs text-fg">
              <strong>Manual API paths needed:</strong> No public API endpoints were automatically discovered from this website yet. Run a scan first, or enter <strong>Unauthenticated</strong>, <strong>Owner resource</strong>, and <strong>Cross-tenant resource</strong> GET paths manually below.
            </div>
          )}
          {discoveredEndpoints.length > 0 && (
                <Button size="sm" variant="secondary" onClick={autoFillFromPublicScan}>
                  Auto-fill from public scan ({discoveredEndpoints.length})
                </Button>
              )}
              <Badge tone={cfg?.apiAuthz.configured ? 'ok' : 'neutral'}>{cfg?.apiAuthz.configured ? 'Configured (masked)' : 'Not configured'}</Badge>
            </div>
          </div>
          {discoveredEndpoints.length === 0 && (!ownerResourcePath.trim() || !crossTenantResourcePath.trim()) && (
            <div className="rounded-md border border-warn/50 bg-warn-soft p-3 text-xs text-fg">
              <strong>Manual API paths needed:</strong> No public API endpoints were automatically discovered from this website yet. Run a scan first, or enter <strong>Unauthenticated</strong>, <strong>Owner resource</strong>, and <strong>Cross-tenant resource</strong> GET paths manually below.
            </div>
          )}
          {discoveredEndpoints.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted">
              <span>Discovered public routes:</span>
              {discoveredEndpoints.slice(0, 8).map((ep) => (
                <button
                  key={ep}
                  type="button"
                  className="cursor-pointer rounded border border-border bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-fg hover:border-accent"
                  onClick={() => setOwnerResourcePath(ep)}
                  title="Click to use as Owner resource path"
                >
                  {ep}
                </button>
              ))}
            </div>
          )}
          {cfg?.apiAuthz.configured && (
            <p className="text-[11px] text-muted">
              Token A: {cfg.apiAuthz.ownerTokenMask ?? '—'} · Token B: {cfg.apiAuthz.otherTenantTokenMask ?? '—'} · Account A: {cfg.apiAuthz.accountAEmail ?? '—'} {cfg.apiAuthz.hasAccountAPassword ? '(password saved)' : ''} · Account B: {cfg.apiAuthz.accountBEmail ?? '—'} {cfg.apiAuthz.hasAccountBPassword ? '(password saved)' : ''}
            </p>
          )}
          <div className="grid gap-2 md:grid-cols-3">
            <Field id={`${item.id}-auth-type`} label="Authentication type">
              <select className="h-9 w-full rounded-md border border-border bg-bg px-2 text-xs" value={authType} onChange={(e) => setAuthType(e.target.value as 'BEARER' | 'COOKIE' | 'API_KEY' | 'BASIC' | 'SESSION_LOGIN')}>
                <option value="BEARER">BEARER</option>
                <option value="COOKIE">COOKIE (Session Cookie)</option>
                <option value="API_KEY">API_KEY (Header)</option>
                <option value="BASIC">BASIC</option>
                <option value="SESSION_LOGIN">SESSION_LOGIN</option>
              </select>
            </Field>
            <Field id={`${item.id}-unauth`} label="Unauthenticated GET path (optional)"><Input placeholder="Auto-picked from scan if blank (e.g. /api/me)" value={unauthenticatedPath} onChange={(e) => setUnauthenticatedPath(e.target.value)} /></Field>
            <Field id={`${item.id}-endpoints`} label="Authorized endpoints (optional)"><Input placeholder="Auto-filled from scan if blank" value={endpointsText} onChange={(e) => setEndpointsText(e.target.value)} /></Field>
            <Field id={`${item.id}-owner-path`} label="Owner resource path (optional)"><Input placeholder="Auto-picked from scan if blank (e.g. /api/orders/1)" value={ownerResourcePath} onChange={(e) => setOwnerResourcePath(e.target.value)} /></Field>
            <Field id={`${item.id}-cross-path`} label="Cross-tenant resource path (optional)"><Input placeholder="Auto-picked from scan if blank (e.g. /api/orders/2)" value={crossTenantResourcePath} onChange={(e) => setCrossTenantResourcePath(e.target.value)} /></Field>
            <Field id={`${item.id}-mutating-field`} label="Mutating-test canary field name (required for mutating tests)"><Input placeholder="e.g. nickname or notes — a safe, non-sensitive field" value={mutatingCanaryFieldName} onChange={(e) => setMutatingCanaryFieldName(e.target.value)} /></Field>
            <Field id={`${item.id}-mutating-method`} label="Mutating-test write method">
              <select className="h-9 w-full rounded-md border border-border bg-bg px-2 text-sm" value={mutatingWriteMethod} onChange={(e) => setMutatingWriteMethod(e.target.value as 'POST' | 'PUT' | 'PATCH')}>
                <option value="PATCH">PATCH</option>
                <option value="PUT">PUT</option>
                <option value="POST">POST</option>
              </select>
            </Field>
            <Field id={`${item.id}-admin-only-path`} label="Admin/elevated-only endpoint (optional, for BFLA)"><Input placeholder="e.g. /api/admin/users" value={adminOnlyEndpointPath} onChange={(e) => setAdminOnlyEndpointPath(e.target.value)} /></Field>
            <Field id={`${item.id}-reset-path`} label="Password-reset request path (optional)"><Input placeholder="e.g. /auth/forgot-password" value={passwordResetRequestPath} onChange={(e) => setPasswordResetRequestPath(e.target.value)} /></Field>
            <Field id={`${item.id}-reset-email-field`} label="Password-reset email field name"><Input value={passwordResetEmailField} onChange={(e) => setPasswordResetEmailField(e.target.value)} /></Field>
            <Field id={`${item.id}-webhook-path`} label="Webhook/IPN endpoint (required for Webhook Signature & Replay Tests)"><Input placeholder="e.g. /webhooks/stripe" value={webhookEndpointPath} onChange={(e) => setWebhookEndpointPath(e.target.value)} /></Field>
            <Field id={`${item.id}-webhook-sig-header`} label="Webhook signature header name"><Input placeholder="e.g. Stripe-Signature (defaults to x-webhook-signature)" value={webhookSignatureHeaderName} onChange={(e) => setWebhookSignatureHeaderName(e.target.value)} /></Field>
            <Field id={`${item.id}-coupon-path`} label="Coupon/cart-apply endpoint (required for Coupon tests)"><Input placeholder="e.g. /cart/apply-coupon" value={couponApplyPath} onChange={(e) => setCouponApplyPath(e.target.value)} /></Field>
            <Field id={`${item.id}-coupon-code`} label="Admin-confirmed valid test coupon code"><Input placeholder="A code you confirmed is redeemable on the test cart" value={couponTestCode} onChange={(e) => setCouponTestCode(e.target.value)} /></Field>
            <Field id={`${item.id}-coupon-field`} label="Coupon code JSON field name"><Input placeholder="Defaults to couponCode" value={couponCodeFieldName} onChange={(e) => setCouponCodeFieldName(e.target.value)} /></Field>
            <Field id={`${item.id}-stored-xss-submit`} label="Stored XSS: content-write path (required for Stored XSS)"><Input placeholder="e.g. /profile/update or /reviews" value={storedXssSubmitPath} onChange={(e) => setStoredXssSubmitPath(e.target.value)} /></Field>
            <Field id={`${item.id}-stored-xss-view`} label="Stored XSS: view path that renders it"><Input placeholder="e.g. /profile or /reviews" value={storedXssViewPath} onChange={(e) => setStoredXssViewPath(e.target.value)} /></Field>
            <Field id={`${item.id}-stored-xss-field`} label="Stored XSS: submit field name"><Input placeholder="e.g. bio, comment" value={storedXssFieldName} onChange={(e) => setStoredXssFieldName(e.target.value)} /></Field>
            <Field id={`${item.id}-sqli-post-path`} label="SQLi POST: safe query/search endpoint (optional)"><Input placeholder="e.g. /api/search" value={sqlInjectionPostPath} onChange={(e) => setSqlInjectionPostPath(e.target.value)} /></Field>
            <Field id={`${item.id}-sqli-post-field`} label="SQLi POST: JSON field name"><Input placeholder="Defaults to q" value={sqlInjectionPostField} onChange={(e) => setSqlInjectionPostField(e.target.value)} /></Field>
            <Field id={`${item.id}-refund-path`} label="Refund/return/RMA request endpoint (required for Refund Abuse)"><Input placeholder="e.g. /account/orders/refund" value={refundRequestPath} onChange={(e) => setRefundRequestPath(e.target.value)} /></Field>
            <Field id={`${item.id}-refund-order`} label="Synthetic test order reference"><Input placeholder="A staging order safe to refund-test" value={refundTestOrderReference} onChange={(e) => setRefundTestOrderReference(e.target.value)} /></Field>
            <Field id={`${item.id}-refund-order-field`} label="Refund: order-reference JSON field"><Input placeholder="Defaults to orderId" value={refundOrderFieldName} onChange={(e) => setRefundOrderFieldName(e.target.value)} /></Field>
            <Field id={`${item.id}-refund-amount-field`} label="Refund: amount JSON field"><Input placeholder="Defaults to amount" value={refundAmountFieldName} onChange={(e) => setRefundAmountFieldName(e.target.value)} /></Field>
            <Field id={`${item.id}-refund-total`} label="Refund: authoritative order total (for over-amount check)"><Input type="number" placeholder="e.g. 100" value={refundOrderTotal} onChange={(e) => setRefundOrderTotal(e.target.value)} /></Field>
            <Field id={`${item.id}-workflow-path`} label="Workflow: later-stage step endpoint (required for Workflow Bypass)"><Input placeholder="e.g. /checkout/review (no pay/charge)" value={workflowLaterStepPath} onChange={(e) => setWorkflowLaterStepPath(e.target.value)} /></Field>
            <Field id={`${item.id}-workflow-method`} label="Workflow: step HTTP method">
              <select className="w-full rounded-md border border-neutral-700 bg-neutral-900 px-2 py-1 text-xs" value={workflowLaterStepMethod} onChange={(e) => setWorkflowLaterStepMethod(e.target.value as 'POST' | 'PUT' | 'PATCH')}>
                <option value="POST">POST</option>
                <option value="PUT">PUT</option>
                <option value="PATCH">PATCH</option>
              </select>
            </Field>
            <Field id={`${item.id}-acc-a-email`} label="Test account A email"><Input value={accountAEmail} onChange={(e) => setAccountAEmail(e.target.value)} /></Field>
            <Field id={`${item.id}-acc-a-pass`} label="Test account A password"><Input type={showSecrets ? 'text' : 'password'} autoComplete="off" placeholder={cfg?.apiAuthz.hasAccountAPassword ? 'Saved (enter new password to replace)' : 'Optional password'} value={accountAPassword} onChange={(e) => setAccountAPassword(e.target.value)} /></Field>
            <Field id={`${item.id}-acc-b-email`} label="Test account B email"><Input value={accountBEmail} onChange={(e) => setAccountBEmail(e.target.value)} /></Field>
            <Field id={`${item.id}-acc-b-pass`} label="Test account B password"><Input type={showSecrets ? 'text' : 'password'} autoComplete="off" placeholder={cfg?.apiAuthz.hasAccountBPassword ? 'Saved (enter new password to replace)' : 'Optional password'} value={accountBPassword} onChange={(e) => setAccountBPassword(e.target.value)} /></Field>
            {authType !== 'SESSION_LOGIN' && (
              <>
                <Field id={`${item.id}-tok-a`} label="Account A token / cookie / API key"><Input type={showSecrets ? 'text' : 'password'} autoComplete="off" placeholder={cfg?.apiAuthz.ownerTokenMask ? `Saved (${cfg.apiAuthz.ownerTokenMask}) — enter new value to replace` : 'Paste bearer token, session cookie, or API key'} value={ownerBearerToken} onChange={(e) => setOwnerBearerToken(e.target.value)} /></Field>
                <Field id={`${item.id}-tok-b`} label="Account B token / cookie (optional)"><Input type={showSecrets ? 'text' : 'password'} autoComplete="off" placeholder={cfg?.apiAuthz.otherTenantTokenMask ? `Saved (${cfg.apiAuthz.otherTenantTokenMask}) — enter new value to replace` : 'Optional second test account for cross-tenant IDOR'} value={otherTenantBearerToken} onChange={(e) => setOtherTenantBearerToken(e.target.value)} /></Field>
              </>
            )}
          </div>
          {authType === 'SESSION_LOGIN' && (
            <div className="space-y-2 rounded-md border border-border/70 bg-card/40 p-2.5">
              <p className="text-[11px] text-muted">
                Just enter the test account email and password above — the tool learns this site&apos;s login by itself (the first time you test or scan) and then fetches a fresh token automatically every time. The boxes below are filled in automatically; you normally never type in them.{cfg?.apiAuthz.ownerTokenMask ? ` Last token: ${cfg.apiAuthz.ownerTokenMask}.` : ''} The grey text in each box below is only an example — type the real value, it is not filled in for you.
              </p>
              <Button
                size="sm"
                variant="secondary"
                loading={discoverLogin.isPending}
                disabled={!accountAEmail.trim() || (!accountAPassword && !cfg?.apiAuthz.hasAccountAPassword)}
                onClick={() => discoverLogin.mutate()}
              >
                Discover login automatically (uses the browser to log in as Test account A and read off the API shape)
              </Button>
              {discoverLogin.isPending && <p className="text-[11px] text-muted">Logging in through the browser and reading off the API shape — this can take up to 20-30 seconds…</p>}
              {discoverLogin.isSuccess && !discoverLogin.data.discovery.success && (
                <p className="text-[11px] text-danger">
                  Login discovery failed: {discoverLogin.data.discovery.error ?? 'unknown error'}
                  {discoverLogin.data.discovery.triedPages?.length ? ` (tried: ${discoverLogin.data.discovery.triedPages.join(', ')})` : ''}
                </p>
              )}
              {discoverLogin.isSuccess && discoverLogin.data.discovery.success && (
                <p className="text-[11px] text-ok">
                  Discovered the login flow ({discoverLogin.data.discovery.loginPath}). The login flow was saved automatically — click &quot;Test saved credentials&quot; now.
                  {discoverLogin.data.discovery.cookieBased ? ' Token appears to be a session cookie.' : ''}
                </p>
              )}
              {discoverLogin.isError && (
                <p className="text-[11px] text-danger">{discoverLogin.error instanceof Error ? discoverLogin.error.message : 'Failed to discover the login flow'}</p>
              )}
              <div className="grid gap-2 md:grid-cols-2">
                <Field id={`${item.id}-login-path`} label="Login endpoint (POST path)"><Input placeholder="/api/auth/login" value={loginPath} onChange={(e) => setLoginPath(e.target.value)} /></Field>
                <Field id={`${item.id}-login-email-field`} label="Email field name in login request body"><Input placeholder="email" value={loginEmailField} onChange={(e) => setLoginEmailField(e.target.value)} /></Field>
                <Field id={`${item.id}-login-password-field`} label="Password field name in login request body"><Input placeholder="password" value={loginPasswordField} onChange={(e) => setLoginPasswordField(e.target.value)} /></Field>
                <Field id={`${item.id}-login-token-path`} label="Token JSON path in login response (optional)"><Input placeholder="e.g. data.accessToken (blank tries common field names)" value={loginTokenJsonPath} onChange={(e) => setLoginTokenJsonPath(e.target.value)} /></Field>
                <Field id={`${item.id}-login-token-header`} label="Token response header name (optional)"><Input placeholder="e.g. x-auth-token (if the token isn't in the JSON body)" value={loginTokenHeaderName} onChange={(e) => setLoginTokenHeaderName(e.target.value)} /></Field>
              </div>
              <Field id={`${item.id}-login-extra-fields`} label="Extra login request fields (optional, one per line: field: value)">
                <Textarea rows={2} placeholder={'client_id: web\nremember_me: true'} value={loginExtraFieldsText} onChange={(e) => setLoginExtraFieldsText(e.target.value)} />
              </Field>
            </div>
          )}
          <Field id={`${item.id}-custom-headers`} label="Custom API headers (optional, one per line: Header-Name: value)">
            <Textarea rows={2} placeholder={'x-gctx-request-origin-locale: en-US\nx-gctx-request-origin-region-id: 10'} value={customHeadersText} onChange={(e) => setCustomHeadersText(e.target.value)} />
          </Field>
          <div className="space-y-2 rounded-md border border-border/70 bg-card/40 p-2.5">
            <h4 className="text-xs font-semibold uppercase tracking-wide text-muted">GraphQL Authorization Boundary Tests</h4>
            <p className="text-[11px] text-muted">
              Operations below are sent to the target verbatim — nothing here is guessed or generated. A query operation runs as a SAFE_ACTIVE check;
              an operation flagged as a mutation also requires the &quot;Mutating Authorization Tests Authorized&quot; confirmation above.
            </p>
            <Field id={`${item.id}-gql-endpoint`} label="GraphQL endpoint (required for GraphQL Authorization Boundary Tests)">
              <Input placeholder="e.g. /graphql" value={graphqlEndpointPath} onChange={(e) => setGraphqlEndpointPath(e.target.value)} />
            </Field>
            <Field id={`${item.id}-gql-cross-op`} label="Cross-tenant operation (BOLA): runs as Account A, targeting a resource owned by Account B">
              <Textarea rows={2} placeholder={'query { order(id: "ACCOUNT_B_ORDER_ID") { id total } }'} value={graphqlCrossTenantOperation} onChange={(e) => setGraphqlCrossTenantOperation(e.target.value)} />
            </Field>
            <label className="flex items-center gap-2 text-xs">
              <input type="checkbox" checked={graphqlCrossTenantOperationIsMutation} onChange={(e) => setGraphqlCrossTenantOperationIsMutation(e.target.checked)} />
              Cross-tenant operation above is a mutation (state-changing)
            </label>
            <Field id={`${item.id}-gql-admin-op`} label="Admin/elevated-only operation (BFLA): runs as Account B (lower-privileged)">
              <Textarea rows={2} placeholder={'query { adminUserList { id email } }'} value={graphqlAdminOperation} onChange={(e) => setGraphqlAdminOperation(e.target.value)} />
            </Field>
            <label className="flex items-center gap-2 text-xs">
              <input type="checkbox" checked={graphqlAdminOperationIsMutation} onChange={(e) => setGraphqlAdminOperationIsMutation(e.target.checked)} />
              Admin-only operation above is a mutation (state-changing)
            </label>
          </div>
          <div className="flex flex-wrap justify-end gap-2">
            {cfg?.apiAuthz.configured && (
              <>
                <Button size="sm" variant="ghost" loading={deleteApiCreds.isPending} onClick={() => deleteApiCreds.mutate()}>
                  <Trash2 className="size-3.5" /> Delete credentials
                </Button>
                <Button size="sm" variant="secondary" loading={verifyApiCreds.isPending} onClick={() => verifyApiCreds.mutate()}>
                  Test saved credentials
                </Button>
              </>
            )}
            <Button
              size="sm"
              variant="secondary"
              loading={saveApiCreds.isPending}
              disabled={
                !cfg?.apiAuthz.configured &&
                ownerBearerToken.trim().length < 6 &&
                !(authType === 'BASIC' && accountAEmail.trim() && accountAPassword.trim()) &&
                !(authType === 'SESSION_LOGIN' && loginPath.trim() && accountAEmail.trim() && accountAPassword.trim())
              }
              onClick={() => saveApiCreds.mutate()}
            >
              {cfg?.apiAuthz.configured ? 'Update encrypted API credentials' : 'Save encrypted API credentials'}
            </Button>
          </div>
          {liveCredVerification && (
            <CredentialVerificationCard
              data={liveCredVerification}
              title="Live Credential Verification Result"
            />
          )}
        </div>

        {/* PostgreSQL Metadata Connector */}
        <div className="space-y-2 rounded-md border border-border bg-surface p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h4 className="text-xs font-semibold uppercase tracking-wide text-muted">PostgreSQL Metadata Security Review</h4>
            <Badge tone={cfg?.dbMetadata.configured ? 'ok' : 'neutral'}>{cfg?.dbMetadata.configured ? `Configured (${cfg.dbMetadata.approvedHostPort})` : 'Not configured'}</Badge>
          </div>
          <Field id={`${item.id}-db-url`} label="Read-only PostgreSQL URL (TLS + allowlisted host required)">
            <Input type="password" autoComplete="off" placeholder="postgresql://readonly:***@approved-db-host:5432/app?sslmode=require" value={dbConnectionString} onChange={(e) => setDbConnectionString(e.target.value)} />
          </Field>
          <div className="flex justify-end gap-2">
            {cfg?.dbMetadata.configured && (
              <Button size="sm" variant="ghost" loading={deleteDbConfig.isPending} onClick={() => deleteDbConfig.mutate()}>
                <Trash2 className="size-3.5" /> Delete DB config
              </Button>
            )}
            <Button size="sm" variant="secondary" loading={saveDbConfig.isPending} disabled={!dbConnectionString.startsWith('postgres')} onClick={() => saveDbConfig.mutate()}>
              Save encrypted DB connector
            </Button>
          </div>
        </div>
      </div>
    </details>
  );
}

export default function DeepScanAdminPage() {
  const qc = useQueryClient();
  const [organizationId, setOrganizationId] = React.useState('');
  const [companyName, setCompanyName] = React.useState('');
  const [contactName, setContactName] = React.useState('');
  const [contactEmail, setContactEmail] = React.useState('');
  const [websiteUrl, setWebsiteUrl] = React.useState('');
  const [documentReference, setDocumentReference] = React.useState('');
  const [includeSqlInjection, setIncludeSqlInjection] = React.useState(false);
  const [includeReflectedXss, setIncludeReflectedXss] = React.useState(false);
  const [includeSsrfCallback, setIncludeSsrfCallback] = React.useState(false);
  const [includeApiSecurity, setIncludeApiSecurity] = React.useState(false);
  const [includeDatabaseMetadata, setIncludeDatabaseMetadata] = React.useState(false);
  const [includePaymentPriceIntegrity, setIncludePaymentPriceIntegrity] = React.useState(true);
  const [includeTokenCapability, setIncludeTokenCapability] = React.useState(true);
  const [includeDomXss, setIncludeDomXss] = React.useState(true);
  const [approveImmediately, setApproveImmediately] = React.useState(true);
  const [notes, setNotes] = React.useState<Record<string, string>>({});
  const [scope, setScope] = React.useState<Record<string, string>>({});
  const [received, setReceived] = React.useState<Record<string, boolean>>({});

  const organizations = useQuery({
    queryKey: ['platform-organizations-for-intake'],
    queryFn: () => api<{ items: OrganizationItem[] }>('/deep-scan-requests/admin/organizations', { org: false }),
  });
  const query = useQuery({
    queryKey: ['platform-deep-scan-requests'],
    queryFn: () => api<{ items: ReviewItem[] }>('/deep-scan-requests/admin', { org: false }),
    refetchInterval: (q) =>
      q.state.data?.items.some((item) => item.latestRun?.status === 'QUEUED' || item.latestRun?.status === 'RUNNING') ? 2500 : false,
  });
  React.useEffect(() => {
    if (!organizationId && organizations.data?.items.length) setOrganizationId(organizations.data.items[0]!.id);
  }, [organizationId, organizations.data]);

  const refresh = async () => {
    await qc.invalidateQueries({ queryKey: ['platform-deep-scan-requests'] });
  };

  const addWebsite = useMutation({
    mutationFn: () => api('/deep-scan-requests/admin', {
      method: 'POST',
      org: false,
      body: {
        organizationId,
        companyName: companyName.trim() || undefined,
        contactName: contactName.trim() || undefined,
        contactEmail,
        websiteUrl,
        documentReference: documentReference || undefined,
        includeSqlInjection,
        includeReflectedXss,
        includeSsrfCallback,
        includeApiSecurity,
        includeDatabaseMetadata,
        includePaymentPriceIntegrity,
        includeTokenCapability,
        includeDomXss,
        approveImmediately,
      },
    }),
    onSuccess: async () => {
      setCompanyName(''); setContactName(''); setContactEmail(''); setWebsiteUrl(''); setDocumentReference('');
      setIncludeSqlInjection(false); setIncludeReflectedXss(false); setIncludeSsrfCallback(false); setIncludeApiSecurity(false); setIncludeDatabaseMetadata(false); setIncludePaymentPriceIntegrity(false); setIncludeTokenCapability(false); setIncludeDomXss(false);
      await refresh();
    },
  });
  const approve = useMutation({
    mutationFn: ({ item, reviewNotes }: { item: ReviewItem; reviewNotes: string }) => api('/deep-scan-requests/admin/' + item.id + '/approve', {
      method: 'POST',
      org: false,
      body: {
        documentsReceived: received[item.id] === true,
        approvedScope: (scope[item.id] || item.websiteHost).split(',').map((x) => x.trim()).filter(Boolean),
        approvedModules: item.requestedModules.filter((m) => EXECUTABLE_MODULES.includes(m)),
        reviewNotes,
        validityDays: 7,
      },
    }),
    onSuccess: refresh,
  });
  const reject = useMutation({
    mutationFn: (item: ReviewItem) => api('/deep-scan-requests/admin/' + item.id + '/reject', { method: 'POST', org: false, body: { reviewNotes: notes[item.id] || 'Request rejected after manual review.' } }),
    onSuccess: refresh,
  });

  return (
    <>
      <PageHeader title="Website Intake & Authorization Review" description="Clients submit only their website URL and email. Platform administrators review passive results, configure active testing credentials, and approve exact scope before running deeper modules." />
      <Card className="mb-4">
        <CardHeader><CardTitle className="flex items-center gap-2"><Plus className="size-4" /> Add website from client email</CardTitle><CardDescription>Add and optionally approve a client website directly after verifying authorization.</CardDescription></CardHeader>
        <CardContent>
          <form className="grid gap-3 md:grid-cols-2" onSubmit={(e) => { e.preventDefault(); addWebsite.mutate(); }}>
            <FormError error={organizations.error} />
            <FormError error={addWebsite.error} />
            <Field id="intake-org" label="Client organization">
              <select className="h-10 w-full rounded-md border border-border bg-bg px-3 text-sm" value={organizationId} onChange={(e) => setOrganizationId(e.target.value)} required>
                <option value="">Select organization</option>
                {organizations.data?.items.map((org) => <option key={org.id} value={org.id}>{org.name}</option>)}
              </select>
            </Field>
            <Field id="intake-company" label="Company name (optional)"><Input placeholder="Defaults to website host" value={companyName} onChange={(e) => setCompanyName(e.target.value)} /></Field>
            <Field id="intake-contact" label="Contact person (optional)"><Input placeholder="Defaults to email name" value={contactName} onChange={(e) => setContactName(e.target.value)} /></Field>
            <Field id="intake-email" label="Business email"><Input type="email" value={contactEmail} onChange={(e) => setContactEmail(e.target.value)} required /></Field>
            <Field id="intake-url" label="Website URL"><Input type="url" placeholder="https://example.com" value={websiteUrl} onChange={(e) => setWebsiteUrl(e.target.value)} required /></Field>
            <Field id="intake-reference" label="Email / authorization document reference" hint="Email subject, received date or internal reference; do not store sensitive document contents here."><Input value={documentReference} onChange={(e) => setDocumentReference(e.target.value)} /></Field>
            <label className="flex items-center gap-2 text-sm text-fg md:col-span-2"><input type="checkbox" checked={includeSqlInjection} onChange={(e) => setIncludeSqlInjection(e.target.checked)} /> Also request the currently available bounded SQL injection assessment (requires separate scope approval).</label>
            <label className="flex items-center gap-2 text-sm text-fg md:col-span-2"><input type="checkbox" checked={includeReflectedXss} onChange={(e) => setIncludeReflectedXss(e.target.checked)} /> Also request safe reflected-input / HTML-context checks (inert non-executable payload only; requires separate scope approval).</label>
            <label className="flex items-center gap-2 text-sm text-fg md:col-span-2"><input type="checkbox" checked={includeSsrfCallback} onChange={(e) => setIncludeSsrfCallback(e.target.checked)} /> Also request SSRF callback verification (GET-only URL parameters; sends only to our configured public HTTPS callback receiver; no internal/private address probing).</label>
            <label className="flex items-center gap-2 text-sm text-fg md:col-span-2"><input type="checkbox" checked={includeApiSecurity} onChange={(e) => setIncludeApiSecurity(e.target.checked)} /> Also request read-only API authentication/IDOR checks (configured by admin below).</label>
            <label className="flex items-center gap-2 text-sm text-fg md:col-span-2"><input type="checkbox" checked={includeDatabaseMetadata} onChange={(e) => setIncludeDatabaseMetadata(e.target.checked)} /> Also request read-only PostgreSQL metadata review (configured by admin below).</label>
            <label className="flex items-center gap-2 text-sm text-fg md:col-span-2"><input type="checkbox" checked={includePaymentPriceIntegrity} onChange={(e) => setIncludePaymentPriceIntegrity(e.target.checked)} /> Payment &amp; Price Integrity Assessment: server-side price validation, cart/order/discount integrity, payment confirmation and webhook security checks, with captured HTTP evidence (read-only on production; requires separate scope approval).</label>
            <label className="flex items-center gap-2 text-sm text-fg md:col-span-2"><input type="checkbox" checked={includeTokenCapability} onChange={(e) => setIncludeTokenCapability(e.target.checked)} /> Token / API capability sweep: what an attacker can reach with the configured token vs. no token (read-only GETs, needs API credentials below).</label>
            <label className="flex items-center gap-2 text-sm text-fg md:col-span-2"><input type="checkbox" checked={includeDomXss} onChange={(e) => setIncludeDomXss(e.target.checked)} /> Browser DOM-based XSS detection: benign canary in the URL fragment traced into dangerous DOM sinks (nothing is sent to the server).</label>
            <label className="flex items-center gap-2 text-sm font-medium text-fg md:col-span-2"><input type="checkbox" checked={approveImmediately} onChange={(e) => setApproveImmediately(e.target.checked)} /> Approve immediately (manual authorization review already completed).</label>
            <div className="flex justify-end md:col-span-2"><Button type="submit" loading={addWebsite.isPending} disabled={!organizationId || !contactEmail.trim() || !websiteUrl.trim()}>{approveImmediately ? 'Add & approve website' : 'Add to review queue'}</Button></div>
          </form>
        </CardContent>
      </Card>
      <FormError error={query.error} />
      <div className="space-y-4">
        {query.data?.items.length === 0 && <Card><EmptyState icon={ClipboardCheck} title="No websites awaiting review" description="Submitted client websites appear here for review and security configuration." /></Card>}
        {query.data?.items.map((item) => (
          <Card key={item.id}>
            <CardHeader>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div><CardTitle>{item.companyName}</CardTitle><CardDescription>{item.organizationName} · {item.contactName} · {item.contactEmail}</CardDescription></div>
                <Badge tone={item.status === 'PENDING_REVIEW' ? 'warn' : item.status === 'APPROVED' ? 'ok' : 'danger'}>{item.status.replaceAll('_', ' ')}</Badge>
              </div>
            </CardHeader>
            <CardContent className="space-y-3">
              <p className="break-all font-mono text-sm">{item.websiteUrl}</p>
              <div className="flex flex-wrap gap-2 text-xs text-muted">
                <span>Requested scope: {item.requestedScope.join(', ')}</span>
                {item.passiveScan && (
                  <>
                    <span>·</span>
                    <span>Passive scan: {item.passiveScan.status}{item.passiveScan.overallRiskScore !== null ? ` (Score ${item.passiveScan.overallRiskScore}/100)` : ''}</span>
                  </>
                )}
              </div>
              <div className="flex flex-wrap gap-2">
                {item.requestedModules.map((m) => <Badge key={m}>{MODULE_LABELS[m] ?? m}</Badge>)}
                {item.securityConfig?.apiAuthz.configured && <Badge tone="ok">API credentials configured</Badge>}
                {item.securityConfig?.dbMetadata.configured && <Badge tone="ok">DB connector configured</Badge>}
              </div>
              <p className="text-xs text-muted">Email document reference: {item.documentReference || 'Not supplied'}</p>

              <AdminSecurityConfigPanel item={item} onUpdated={refresh} />

              {item.status === 'PENDING_REVIEW' && (
                <div className="grid gap-3 border-t border-border pt-3 md:grid-cols-2">
                  <Field id={item.id + '-scope'} label="Approved scope"><Input value={scope[item.id] ?? item.websiteHost} onChange={(e) => setScope((s) => ({ ...s, [item.id]: e.target.value }))} /></Field>
                  <Field id={item.id + '-notes'} label="Manual review notes"><Textarea rows={2} value={notes[item.id] ?? ''} onChange={(e) => setNotes((s) => ({ ...s, [item.id]: e.target.value }))} /></Field>
                  <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={received[item.id] ?? false} onChange={(e) => setReceived((s) => ({ ...s, [item.id]: e.target.checked }))} /> Authorization document received and manually reviewed</label>
                  <div className="flex flex-wrap justify-end gap-2 md:col-span-2">
                    <Button variant="secondary" onClick={() => reject.mutate(item)} loading={reject.isPending}>Reject</Button>
                    <Button onClick={() => approve.mutate({ item, reviewNotes: notes[item.id] || '' })} loading={approve.isPending} disabled={!received[item.id] || !item.requestedModules.some((m) => EXECUTABLE_MODULES.includes(m)) || (notes[item.id] || '').trim().length < 5}>Approve scope</Button>
                  </div>
                </div>
              )}
              {item.status !== 'PENDING_REVIEW' && item.reviewNotes && <p className="text-sm text-muted">{item.reviewNotes}</p>}
            </CardContent>
          </Card>
        ))}
      </div>
    </>
  );
}
